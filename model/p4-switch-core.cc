/*
 * Copyright (c) 2025 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

#define SPDLOG_ACTIVE_LEVEL SPDLOG_LEVEL_OFF

#ifdef Mutex
#undef Mutex
#endif

// Undefine conflicting macro if it exists
#ifdef registry_t
#undef registry_t
#endif

#include <bm/spdlog/spdlog.h>
// The externs of PSA and PNA programs (before the #undef: they include syslog.h)
#include "../utils/psa_externs/psa_counter.h"
#include "../utils/psa_externs/psa_meter.h"
#undef LOG_INFO
#undef LOG_ERROR
#undef LOG_DEBUG

#include "ns3/log.h"
#include "ns3/node.h"
#include "ns3/p4-flow-table-loader.h"
#include "ns3/p4-switch-core.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/rng-seed-manager.h"
#include "ns3/simulator.h"
#include "ns3/switched-ethernet-channel.h"

#include <algorithm>
#include <array>
#include <bm/bm_runtime/bm_runtime.h>
#include <bm/bm_sim/dev_mgr.h>
#include <bm/bm_sim/meters.h>
#include <bm/bm_sim/options_parse.h>
#include <bm/bm_sim/port_monitor.h>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <json/json.h>
#include <map>
#include <memory>
#include <netinet/in.h>
#include <spawn.h>
#include <sstream>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <type_traits>
#include <unistd.h>

#ifndef MFD_NOEXEC_SEAL // glibc before 2.39
#define MFD_NOEXEC_SEAL 0x0008U
#endif

NS_LOG_COMPONENT_DEFINE("P4SwitchCore");

namespace
{

/// The current simulation time on the clock of BMv2's meters
bm::Meter::clock::time_point
MeterClockNow()
{
    return bm::Meter::clock::time_point(std::chrono::duration_cast<bm::Meter::clock::duration>(
        std::chrono::nanoseconds(ns3::Simulator::Now().GetNanoSeconds())));
}

/// Whether BMv2's meters take a time source (patches/bmv2-meter-clock.patch)
template <typename M, typename = void>
struct HasMeterTimeSource : std::false_type
{
};

template <typename M>
struct HasMeterTimeSource<M, std::void_t<decltype(M::set_time_source(&MeterClockNow))>>
    : std::true_type
{
};

/// Make BMv2's meters count simulation time, if they take a time source
template <typename M>
void
UseSimulationTimeForMeters()
{
    if constexpr (HasMeterTimeSource<M>::value)
    {
        M::set_time_source(&MeterClockNow);
    }
}

/**
 * Run a shell command with this standard input and return what it writes to its
 * standard output and error. The command gets no other descriptor of this process:
 * a runtime CLI that held the listening Thrift sockets of the switches would wait
 * for itself forever if this process ended while it runs. (With glibc before 2.34,
 * which cannot close them, it inherits them as before.)
 */
std::string
RunWithInput(const std::string& command, int input)
{
    int out[2];
    if (pipe2(out, O_CLOEXEC) != 0)
    {
        return std::string("cannot create a pipe: ") + std::strerror(errno);
    }
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, out[1], STDERR_FILENO);
#if defined(__GLIBC__) && __GLIBC_PREREQ(2, 34)
    posix_spawn_file_actions_addclosefrom_np(&actions, STDERR_FILENO + 1);
#endif
    const char* argv[] = {"sh", "-c", command.c_str(), nullptr};
    pid_t pid;
    int rc =
        posix_spawn(&pid, "/bin/sh", &actions, nullptr, const_cast<char* const*>(argv), environ);
    posix_spawn_file_actions_destroy(&actions);
    close(out[1]);
    std::string output;
    if (rc != 0)
    {
        output = std::string("cannot run /bin/sh: ") + std::strerror(rc);
    }
    else
    {
        std::array<char, 4096> buffer;
        for (ssize_t n; (n = read(out[0], buffer.data(), buffer.size())) != 0;)
        {
            if (n > 0)
            {
                output.append(buffer.data(), n);
            }
            else if (errno != EINTR)
            {
                break;
            }
        }
        while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR)
        {
        }
    }
    close(out[0]);
    return output;
}

/**
 * BMv2 swaps the P4 program only when no packet of the switch holds a PHV
 * (bm::SwitchWContexts::do_swap() waits for that), but it has no public way to
 * ask for this count: the PHV source of the switch is a private member. An
 * explicit template instantiation may name a private member (the usual access
 * checking does not apply to it, C++ standard [temp.explicit]), so
 * PhvSourceAccess, instantiated below, defines PhvSource(), which returns a
 * pointer to that member.
 */
using PhvSourceMember = std::unique_ptr<bm::PHVSourceIface> bm::SwitchWContexts::*;

/// Selects PhvSource()
struct PhvSourceTag
{
    friend PhvSourceMember PhvSource(PhvSourceTag);
};

/// Defines PhvSource() to return \p Member
template <PhvSourceMember Member>
struct PhvSourceAccess
{
    friend PhvSourceMember PhvSource(PhvSourceTag)
    {
        return Member;
    }
};

template struct PhvSourceAccess<&bm::SwitchWContexts::phv_source>;

/**
 * BMv2 device manager without ports. P4sim moves the packets between BMv2 and
 * ns-3 itself, so a switch needs no BMv2 port and P4sim never starts a device
 * manager. Without this one, init_from_options_parser() creates BMv2's default
 * device manager (BMI), whose destructor joins a thread that only a start
 * creates: with glibc 2.43 (Ubuntu 26.04) every simulation then crashes at its
 * end (BMv2 1.15.8, bmi_port_destroy_mgr()). This one starts no thread and
 * opens no socket.
 */
class NoPortsDevMgr : public bm::DevMgrIface
{
  public:
    NoPortsDevMgr()
    {
        p_monitor = bm::PortMonitorIface::make_dummy();
    }

  private:
    ReturnCode port_add_(const std::string& /* ifaceName */,
                         port_t /* port */,
                         const PortExtras& /* extras */) override
    {
        return ReturnCode::UNSUPPORTED;
    }

    ReturnCode port_remove_(port_t /* port */) override
    {
        return ReturnCode::UNSUPPORTED;
    }

    void transmit_fn_(port_t /* port */, const char* /* buffer */, int /* len */) override
    {
    }

    void start_() override
    {
    }

    ReturnCode set_packet_handler_(const PacketHandler& /* handler */, void* /* cookie */) override
    {
        return ReturnCode::SUCCESS;
    }

    bool port_is_up_(port_t /* port */) const override
    {
        return false;
    }

    std::map<port_t, PortInfo> get_port_info_() const override
    {
        return {};
    }
};

/// Default first port of the automatic Thrift port allocation
constexpr int P4SIM_DEFAULT_THRIFT_PORT_BASE = 9090;
/// Number of ports tried by the automatic Thrift port allocation
constexpr int P4SIM_THRIFT_PORT_SEARCH_RANGE = 1000;

/// First port of the automatic allocation: $P4SIM_THRIFT_PORT_BASE or 9090
int
GetThriftPortBase()
{
    const char* env = std::getenv("P4SIM_THRIFT_PORT_BASE");
    if (env == nullptr || *env == '\0')
    {
        return P4SIM_DEFAULT_THRIFT_PORT_BASE;
    }
    char* end = nullptr;
    long base = std::strtol(env, &end, 10);
    if (*end != '\0' || base < 1 || base > 65535)
    {
        NS_FATAL_ERROR("Invalid P4SIM_THRIFT_PORT_BASE='" << env
                                                          << "' (expected a port number)");
    }
    return static_cast<int>(base);
}

/// True if nothing listens on TCP port \p port (a bind attempt succeeds)
bool
IsTcpPortFree(int port)
{
    int sock = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0)
    {
        return true; // cannot check; BMv2 reports a real conflict later
    }
    int one = 1;
    // Like the Thrift server: a connection in TIME_WAIT does not make the port busy
    ::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(static_cast<uint16_t>(port));
    bool isFree = ::bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    ::close(sock);
    return isFree;
}

/// True if a server on this host accepts TCP connections on port \p port
bool
ServerListens(int port)
{
    int sock = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0)
    {
        return false;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<uint16_t>(port));
    bool listens = ::connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    ::close(sock);
    return listens;
}

/**
 * Reserve \p port for this process if it is free.
 *
 * The reservation is an exclusive flock() on /tmp/p4sim-thrift-<port>.lock. It
 * is held until the process exits (the kernel also releases it on a crash), so
 * p4sim processes running in parallel, e.g. under test.py, never pick the same
 * port. A port that another program listens on is skipped as well.
 */
bool
TryReservePort(int port)
{
    std::string lockPath = "/tmp/p4sim-thrift-" + std::to_string(port) + ".lock";
    int fd = ::open(lockPath.c_str(), O_RDONLY | O_CREAT | O_CLOEXEC, 0666);
    if (fd < 0)
    {
        return false;
    }
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0)
    {
        ::close(fd); // reserved by another p4sim process (or another switch of ours)
        return false;
    }
    if (!IsTcpPortFree(port))
    {
        ::close(fd); // releases the lock
        return false;
    }
    // Keep the descriptor open on purpose: it holds the reservation.
    static std::vector<int> s_reservations;
    s_reservations.push_back(fd);
    return true;
}

/// Thrift port for a switch: \p requested if it is free, or the first free port (0)
int
AllocateThriftPort(uint16_t requested, int switchId)
{
    if (requested != 0)
    {
        if (!TryReservePort(requested))
        {
            NS_FATAL_ERROR("P4 switch " << switchId << ": Thrift port " << requested
                                        << " is already in use by another p4sim process or "
                                           "another program. Choose another ThriftPort, or "
                                           "use 0 to pick a free port automatically.");
        }
        return requested;
    }
    int base = GetThriftPortBase();
    int last = std::min(base + P4SIM_THRIFT_PORT_SEARCH_RANGE, 65536);
    for (int port = base; port < last; ++port)
    {
        if (TryReservePort(port))
        {
            return port;
        }
    }
    NS_FATAL_ERROR("P4 switch " << switchId << ": no free Thrift port in [" << base << ", "
                                << last << "). Set P4SIM_THRIFT_PORT_BASE to another range.");
    return -1;
}

/// BMv2 log level for a name such as "trace" or "off" (case-insensitive)
bm::Logger::LogLevel
ParseBmLogLevel(std::string name)
{
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) {
        return std::tolower(c);
    });
    using L = bm::Logger::LogLevel;
    static const std::map<std::string, L> levels = {
        {"trace", L::TRACE},
        {"debug", L::DEBUG},
        {"info", L::INFO},
        {"notice", L::NOTICE},
        {"warn", L::WARN},
        {"warning", L::WARN},
        {"error", L::ERROR},
        {"critical", L::CRITICAL},
        {"alert", L::ALERT},
        {"emerg", L::EMERG},
        {"off", L::OFF},
    };
    auto it = levels.find(name);
    if (it == levels.end())
    {
        NS_FATAL_ERROR("Invalid BmLogLevel '" << name
                                              << "': expected trace, debug, info, notice, warn, "
                                                 "error, critical, alert, emerg or off");
    }
    return it->second;
}

} // namespace

namespace ns3
{

static constexpr uint16_t MAX_MIRROR_SESSION_ID = (1u << 15) - 1;

namespace
{

/// The switch that loads a P4 program in this thread (see LoadingRandomEngine())
thread_local P4SwitchCore* g_loadingSwitch = nullptr;

/// Marks \p sw as the switch that loads a program in this thread, while it exists
class LoadingSwitchScope
{
  public:
    explicit LoadingSwitchScope(P4SwitchCore* sw)
        : m_previous(g_loadingSwitch)
    {
        g_loadingSwitch = sw;
    }

    ~LoadingSwitchScope()
    {
        g_loadingSwitch = m_previous;
    }

    LoadingSwitchScope(const LoadingSwitchScope&) = delete;
    LoadingSwitchScope& operator=(const LoadingSwitchScope&) = delete;

  private:
    P4SwitchCore* m_previous; ///< the switch marked before
};

} // namespace

class P4SwitchCore::MirroringSessions
{
  public:
    bool add_session(int mirror_id, const MirroringSessionConfig& config)
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (0 <= mirror_id && mirror_id <= MAX_MIRROR_SESSION_ID)
        {
            sessions_map[mirror_id] = config;
            NS_LOG_INFO("Session added with mirror_id=" << mirror_id);
            return true;
        }
        else
        {
            NS_LOG_ERROR("mirror_id out of range. No session added.");
            return false;
        }
    }

    bool delete_session(int mirror_id)
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (0 <= mirror_id && mirror_id <= MAX_MIRROR_SESSION_ID)
        {
            bool erased = sessions_map.erase(mirror_id) == 1;
            if (erased)
            {
                NS_LOG_INFO("Session deleted with mirror_id=" << mirror_id);
            }
            else
            {
                NS_LOG_WARN("No session found for mirror_id=" << mirror_id);
            }
            return erased;
        }
        else
        {
            NS_LOG_ERROR("mirror_id out of range. No session deleted.");
            return false;
        }
    }

    bool get_session(int mirror_id, MirroringSessionConfig* config) const
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = sessions_map.find(mirror_id);
        if (it == sessions_map.end())
        {
            NS_LOG_WARN("No session found for mirror_id=" << mirror_id);
            return false;
        }
        *config = it->second;
        NS_LOG_INFO("Session retrieved for mirror_id=" << mirror_id);
        return true;
    }

  private:
    mutable std::mutex mutex;
    std::unordered_map<int, MirroringSessionConfig> sessions_map;
};

// P4SwitchCore.cpp
P4SwitchCore::P4SwitchCore(P4SwitchNetDevice* netDevice,
                           bool enableSwap,
                           uint32_t dropPort)
    : bm::Switch(enableSwap),
      m_switchNetDevice(netDevice),
      m_dropPort(dropPort),
      m_pre(new bm::McSimplePreLAG()),
      m_startTimestamp(Simulator::Now().GetNanoSeconds()),
      m_mirroringSessions(new MirroringSessions())
{
    static int switch_id = 1;
    m_p4SwitchId = switch_id++;
    // The device creates its core when the simulation initializes it
    m_simulationThread = std::this_thread::get_id();
    // Before the first program is loaded: its meters count time from now on
    UseSimulationTimeForMeters<bm::Meter>();
    NS_LOG_INFO("Initialized P4 Switch with ID: " << m_p4SwitchId);
}

P4SwitchCore::~P4SwitchCore()
{
    // A pending ServeIngress() must not run on a destroyed core, nor a pending
    // ReleaseFromPipeline() or TrySwap(). The packets still in the pipeline and
    // the frames held for a swap are freed with it.
    Simulator::Cancel(m_ingressEvent);
    Simulator::Cancel(m_pipelineEvent);
    Simulator::Cancel(m_swapEvent);
    // In case P4SwitchNetDevice::DoDispose() did not: the Thrift server keeps
    // running and must not reach this switch any more
    StopThriftServices();
}

bm::RuntimeInterface::ErrorCode
P4SwitchCore::load_new_config(const std::string& newConfig)
{
    // BMv2 creates the primitives and externs of the program now (see
    // LoadingRandomEngine())
    LoadingSwitchScope loading(this);
    bm::RuntimeInterface::ErrorCode rc = bm::SwitchWContexts::load_new_config(newConfig);
    if (rc == bm::RuntimeInterface::SUCCESS)
    {
        m_newConfigLoaded = true;
    }
    return rc;
}

bm::RuntimeInterface::ErrorCode
P4SwitchCore::swap_configs()
{
    if (!m_newConfigLoaded)
    {
        // Swapping is disabled, or no program is loaded: BMv2 returns the error
        return bm::SwitchWContexts::swap_configs();
    }
    m_swapPending = true;
    // The runtime CLI calls from the Thrift server's thread: then the
    // simulation swaps at the next packet event of this switch.
    if (std::this_thread::get_id() == m_simulationThread)
    {
        TrySwap();
    }
    return bm::RuntimeInterface::SUCCESS;
}

bm::MatchErrorCode
P4SwitchCore::mt_delete_entry(bm::cxt_id_t cxt_id,
                              const std::string& table_name,
                              bm::entry_handle_t handle)
{
    bm::MatchErrorCode rc = bm::SwitchWContexts::mt_delete_entry(cxt_id, table_name, handle);
    if (rc == bm::MatchErrorCode::SUCCESS && cxt_id == 0 && m_learningTable)
    {
        m_learningTable->OnEntryDeleted(table_name, handle);
    }
    return rc;
}

bm::MatchErrorCode
P4SwitchCore::mt_clear_entries(bm::cxt_id_t cxt_id,
                               const std::string& table_name,
                               bool reset_default_entry)
{
    bm::MatchErrorCode rc =
        bm::SwitchWContexts::mt_clear_entries(cxt_id, table_name, reset_default_entry);
    if (rc == bm::MatchErrorCode::SUCCESS && cxt_id == 0 && m_learningTable)
    {
        m_learningTable->OnTableCleared(table_name);
    }
    return rc;
}

bm::RuntimeInterface::ErrorCode
P4SwitchCore::reset_state()
{
    bm::RuntimeInterface::ErrorCode rc = bm::SwitchWContexts::reset_state();
    if (m_learningTable)
    {
        m_learningTable->Forget(); // BMv2 emptied every table
    }
    return rc;
}

// The counter and meter calls of the runtime API, as in BMv2's psa_switch: a
// name of a Counter or Meter extern reaches the extern; any other name goes
// to BMv2's counter and meter arrays. The extern is looked up in its own
// block: the lookup holds a lock that BMv2's array calls take again.

bm::Counter::CounterErrorCode
P4SwitchCore::read_counters(bm::cxt_id_t cxt_id,
                            const std::string& counter_name,
                            size_t index,
                            bm::MatchTableAbstract::counter_value_t* bytes,
                            bm::MatchTableAbstract::counter_value_t* packets)
{
    {
        auto ex = get_context(cxt_id)->get_extern_instance(counter_name);
        if (auto* counter = dynamic_cast<bm::psa::PSA_Counter*>(ex.get()))
        {
            if (index >= counter->size())
            {
                return bm::Counter::CounterErrorCode::INVALID_INDEX;
            }
            return counter->get_counter(index).query_counter(bytes, packets);
        }
    }
    return bm::Switch::read_counters(cxt_id, counter_name, index, bytes, packets);
}

bm::Counter::CounterErrorCode
P4SwitchCore::reset_counters(bm::cxt_id_t cxt_id, const std::string& counter_name)
{
    {
        auto ex = get_context(cxt_id)->get_extern_instance(counter_name);
        if (auto* counter = dynamic_cast<bm::psa::PSA_Counter*>(ex.get()))
        {
            return counter->reset_counters();
        }
    }
    return bm::Switch::reset_counters(cxt_id, counter_name);
}

bm::Counter::CounterErrorCode
P4SwitchCore::write_counters(bm::cxt_id_t cxt_id,
                             const std::string& counter_name,
                             size_t index,
                             bm::MatchTableAbstract::counter_value_t bytes,
                             bm::MatchTableAbstract::counter_value_t packets)
{
    {
        auto ex = get_context(cxt_id)->get_extern_instance(counter_name);
        if (auto* counter = dynamic_cast<bm::psa::PSA_Counter*>(ex.get()))
        {
            if (index >= counter->size())
            {
                return bm::Counter::CounterErrorCode::INVALID_INDEX;
            }
            return counter->get_counter(index).write_counter(bytes, packets);
        }
    }
    return bm::Switch::write_counters(cxt_id, counter_name, index, bytes, packets);
}

bm::Meter::MeterErrorCode
P4SwitchCore::meter_array_set_rates(bm::cxt_id_t cxt_id,
                                    const std::string& meter_name,
                                    const std::vector<bm::Meter::rate_config_t>& configs)
{
    {
        auto ex = get_context(cxt_id)->get_extern_instance(meter_name);
        if (auto* meter = dynamic_cast<bm::psa::PSA_Meter*>(ex.get()))
        {
            return meter->set_rates(configs);
        }
    }
    return bm::Switch::meter_array_set_rates(cxt_id, meter_name, configs);
}

bm::Meter::MeterErrorCode
P4SwitchCore::meter_set_rates(bm::cxt_id_t cxt_id,
                              const std::string& meter_name,
                              size_t idx,
                              const std::vector<bm::Meter::rate_config_t>& configs)
{
    {
        auto ex = get_context(cxt_id)->get_extern_instance(meter_name);
        if (auto* meter = dynamic_cast<bm::psa::PSA_Meter*>(ex.get()))
        {
            if (idx >= meter->size())
            {
                return bm::Meter::MeterErrorCode::INVALID_INDEX;
            }
            return meter->get_meter(idx).set_rates(configs);
        }
    }
    return bm::Switch::meter_set_rates(cxt_id, meter_name, idx, configs);
}

bm::Meter::MeterErrorCode
P4SwitchCore::meter_get_rates(bm::cxt_id_t cxt_id,
                              const std::string& meter_name,
                              size_t idx,
                              std::vector<bm::Meter::rate_config_t>* configs)
{
    {
        auto ex = get_context(cxt_id)->get_extern_instance(meter_name);
        if (auto* meter = dynamic_cast<bm::psa::PSA_Meter*>(ex.get()))
        {
            if (idx >= meter->size())
            {
                return bm::Meter::MeterErrorCode::INVALID_INDEX;
            }
            // Replace the caller's list, as BMv2 does for meter arrays (v1model)
            *configs = meter->get_meter(idx).get_rates();
            return bm::Meter::MeterErrorCode::SUCCESS;
        }
    }
    return bm::Switch::meter_get_rates(cxt_id, meter_name, idx, configs);
}

bm::Meter::MeterErrorCode
P4SwitchCore::meter_reset_rates(bm::cxt_id_t cxt_id, const std::string& meter_name, size_t idx)
{
    {
        auto ex = get_context(cxt_id)->get_extern_instance(meter_name);
        if (auto* meter = dynamic_cast<bm::psa::PSA_Meter*>(ex.get()))
        {
            if (idx >= meter->size())
            {
                return bm::Meter::MeterErrorCode::INVALID_INDEX;
            }
            return meter->get_meter(idx).reset_rates();
        }
    }
    return bm::Switch::meter_reset_rates(cxt_id, meter_name, idx);
}

bool
P4SwitchCore::IsSwapPending() const
{
    return m_swapPending;
}

bool
P4SwitchCore::HoldDuringSwap(Ptr<Packet> frame,
                             int inPort,
                             uint16_t protocol,
                             const Address& destination)
{
    if (!m_swapPending)
    {
        return false;
    }
    m_heldFrames.push_back({frame, inPort, protocol, destination});
    CheckPendingSwap();
    return true;
}

void
P4SwitchCore::CheckPendingSwap()
{
    // After the current event, which may still own the packet that leaves
    if (m_swapPending && !P4simIsPending(m_swapEvent))
    {
        m_swapEvent = Simulator::ScheduleNow(&P4SwitchCore::TrySwap, this);
    }
}

bool
P4SwitchCore::HoldsPackets()
{
    // Frames in a transfer buffer have passed the pipeline and hold no PHV, but
    // they have not left the switch
    for (const auto& kv : m_transferBuffers)
    {
        if (!kv.second.empty())
        {
            return true;
        }
    }
    const std::unique_ptr<bm::PHVSourceIface>& phvSource = this->*PhvSource(PhvSourceTag{});
    for (bm::cxt_id_t cxt = 0; cxt < get_nb_cxts(); cxt++)
    {
        if (phvSource->phvs_in_use(cxt) > 0)
        {
            return true;
        }
    }
    return false;
}

void
P4SwitchCore::TrySwap()
{
    if (!m_swapPending || HoldsPackets())
    {
        return; // CheckPendingSwap() tries again when a packet leaves
    }
    // No packet left: BMv2 swaps at once
    m_swapPending = false;
    m_newConfigLoaded = false;
    bm::RuntimeInterface::ErrorCode rc = bm::SwitchWContexts::swap_configs();
    NS_ABORT_MSG_IF(rc != bm::RuntimeInterface::SUCCESS,
                    "Switch " << m_p4SwitchId << ": the swap failed (BMv2 error " << rc << ")");
    m_learnListsRead = false; // those of the new program
    if (m_learningTable)
    {
        m_learningTable->Forget(); // the tables of the new program are empty
    }
    if (m_programFeatures)
    {
        std::string config = get_config();
        std::string error;
        NS_ABORT_MSG_IF(!m_programFeatures->Load(config, &error),
                        "Switch " << m_p4SwitchId << ": " << error);
    }
    if (m_queueScheduler)
    {
        ResolveSchedulerFields(); // the new program may name them differently
    }
    CheckDirectMeters();
    ProgramSwapped();
    NS_LOG_INFO("Switch " << m_p4SwitchId << " swapped its P4 program; " << m_heldFrames.size()
                          << " held frames enter the pipeline");
    std::deque<HeldFrame> held;
    held.swap(m_heldFrames);
    for (HeldFrame& f : held)
    {
        ReceivePacket(f.frame, f.inPort, f.protocol, f.destination);
    }
}

void
P4SwitchCore::Learn(int listId, const bm::Packet& packet)
{
    NS_LOG_FUNCTION(this << listId);
    get_learn_engine()->learn(listId, packet);

    ReadLearnLists();
    auto list = m_learnLists.find(listId);
    if (list == m_learnLists.end())
    {
        NS_LOG_WARN("Switch " << m_p4SwitchId << ": the P4 program has no learn list " << listId);
        return;
    }
    P4Digest digest;
    digest.listId = static_cast<uint32_t>(listId);
    digest.listName = list->second.name;
    const bm::PHV* phv = packet.get_phv();
    for (const std::string& name : list->second.fields)
    {
        const bm::Field& field = phv->get_field(name);
        const bm::ByteContainer& bytes = field.get_bytes();
        digest.fields.push_back({name,
                                 static_cast<uint32_t>(field.get_nbits()),
                                 std::string(bytes.data(), bytes.size())});
    }
    NS_LOG_DEBUG("Switch " << m_p4SwitchId << ": digest " << digest);
    m_switchNetDevice->NotifyDigest(digest);
    if (m_learningTable)
    {
        m_learningTable->OnDigest(digest);
    }
}

void
P4SwitchCore::ReadLearnLists()
{
    if (m_learnListsRead)
    {
        return;
    }
    m_learnListsRead = true;
    m_learnLists.clear();
    Json::Value root;
    Json::CharReaderBuilder reader;
    std::string errors;
    std::istringstream config(get_config());
    if (!Json::parseFromStream(reader, config, &root, &errors))
    {
        // BMv2 has loaded this JSON, so this does not happen
        NS_LOG_WARN("Switch " << m_p4SwitchId << ": cannot read the learn lists: " << errors);
        return;
    }
    for (const Json::Value& jsonList : root["learn_lists"])
    {
        LearnList& list = m_learnLists[jsonList["id"].asInt()];
        list.name = jsonList["name"].asString();
        for (const Json::Value& element : jsonList["elements"])
        {
            // BMv2 accepts only fields (P4Objects::init_learn_lists())
            if (element["type"].asString() == "field")
            {
                list.fields.push_back(element["value"][0].asString() + "." +
                                      element["value"][1].asString());
            }
        }
    }
}

void
P4SwitchCore::SetPipelineRate(uint64_t pps)
{
    m_ingressServiceTime = (pps == 0) ? Time(0) : Seconds(1.0 / static_cast<double>(pps));
}

void
P4SwitchCore::SetPipelineDelay(Time delay)
{
    NS_ABORT_MSG_IF(delay.IsStrictlyNegative(), "The pipeline delay must not be negative");
    m_pipelineDelay = delay;
}

Time
P4SwitchCore::GetPipelineDelay() const
{
    return m_pipelineDelay;
}

void
P4SwitchCore::SetTargetProfile(std::shared_ptr<const TargetProfile> profile)
{
    m_targetProfile = profile;
}

const TargetProfile*
P4SwitchCore::GetTargetProfile() const
{
    return m_targetProfile.get();
}

void
P4SwitchCore::NoteArrival(Time firstBit, Time lastBit)
{
    m_arrivalNoted = true;
    m_notedArrival = {firstBit, lastBit};
}

void
P4SwitchCore::ForgetArrival(uint64_t packetId)
{
    m_arrivals.erase(packetId);
}

uint64_t
P4SwitchCore::GetEgressBusyDrops() const
{
    return m_egressBusyDrops;
}

void
P4SwitchCore::SetLearningTable(const P4LearningTable::Config& config)
{
    m_learningTable = std::make_unique<P4LearningTable>(*this, config);
}

P4LearningTable*
P4SwitchCore::GetLearningTable() const
{
    return m_learningTable.get();
}

void
P4SwitchCore::WarnOnce(const std::string& message)
{
    if (m_warnings.insert(message).second)
    {
        std::cerr << "P4sim warning: switch " << m_p4SwitchId << ": " << message << std::endl;
    }
}

bool
P4SwitchCore::DirectMetersCountSimulationTime()
{
    return HasMeterTimeSource<bm::Meter>::value;
}

void
P4SwitchCore::CheckDirectMeters()
{
    if (DirectMetersCountSimulationTime())
    {
        return;
    }
    Json::Value root;
    Json::CharReaderBuilder reader;
    std::string errors;
    std::istringstream config(get_config());
    if (!Json::parseFromStream(reader, config, &root, &errors))
    {
        return; // BMv2 has loaded this JSON, so this does not happen
    }
    for (const Json::Value& meter : root["meter_arrays"])
    {
        if (meter["is_direct"].asBool())
        {
            WarnOnce("the direct meter " + meter["name"].asString() +
                     " counts wall-clock time, so its colours depend on how fast the "
                     "simulation runs: this BMv2 lacks patches/bmv2-meter-clock.patch "
                     "(install.sh with BMV2_REBUILD=1 installs a BMv2 with it)");
        }
    }
}

P4SwitchCore::IngressPass::IngressPass(P4SwitchCore& core,
                                       const bm::Packet& packet,
                                       const std::string& parser,
                                       const std::string& pipeline)
    : m_core(core),
      m_packetId(packet.get_packet_id()),
      m_inPort(static_cast<uint32_t>(packet.get_ingress_port())),
      m_bytes(static_cast<uint32_t>(packet.get_data_size())),
      m_parser(parser),
      m_previousSet(core.m_passReleaseSet),
      m_previousRelease(core.m_passRelease),
      m_previousBytes(core.m_passBytes)
{
    core.m_passReleaseSet = false;
    if (core.m_targetProfile &&
        core.m_targetProfile->ingressModel == TargetProfile::IngressModel::FRANCO_LINEAR)
    {
        m_collector = std::make_unique<LatencyFeatureCollector>(&m_features, parser, pipeline);
    }
}

void
P4SwitchCore::IngressPass::IngressDone()
{
    if (m_collector)
    {
        m_collector->Stop();
    }
    if (!m_core.m_targetProfile)
    {
        return;
    }
    // The latency counts from the first bit (cut-through) or the last bit of
    // the frame; a packet that is not a received frame (resubmit,
    // recirculation) enters the pipeline now
    Time now = Simulator::Now();
    Time base = now;
    auto arrival = m_core.m_arrivals.find(m_packetId);
    if (arrival != m_core.m_arrivals.end())
    {
        base = m_core.m_targetProfile->forwardingMode == TargetProfile::ForwardingMode::CUT_THROUGH
                   ? arrival->second.firstBit
                   : arrival->second.lastBit;
        m_core.m_arrivals.erase(arrival);
    }
    // A packet that waited for the pipeline (SwitchRate) takes the time of the
    // pipeline after the wait, as with PipelineDelay
    ProfileDelay delay = m_core.ProfileLatency(m_inPort, m_bytes, m_parser, m_features);
    m_core.m_passRelease = std::max(now, base + delay.beforePipeline) + delay.inPipeline;
    m_core.m_passBytes = m_bytes;
    m_core.m_passReleaseSet = true;
}

P4SwitchCore::IngressPass::~IngressPass()
{
    m_core.m_arrivals.erase(m_packetId);
    m_core.m_passReleaseSet = m_previousSet;
    m_core.m_passRelease = m_previousRelease;
    m_core.m_passBytes = m_previousBytes;
}

P4SwitchCore::ProfileDelay
P4SwitchCore::ProfileLatency(uint32_t inPort,
                             uint32_t bytes,
                             const std::string& parser,
                             const PacketLatencyFeatures& features)
{
    const TargetProfile& profile = *m_targetProfile;
    if (profile.ingressModel == TargetProfile::IngressModel::FIXED)
    {
        // Cut-through: the fixed latency counts from the first bit, while the
        // frame is still arriving (and the switch has no input buffer);
        // store-and-forward: from when the pipeline takes the frame
        if (profile.forwardingMode == TargetProfile::ForwardingMode::CUT_THROUGH)
        {
            return {profile.fixedLatency, Time(0)};
        }
        return {Time(0), profile.fixedLatency};
    }

    // Model A for the ingress pipeline. Its baseline contains the first parse
    // state (Ethernet); the other states and the tables that matched add to it.
    std::vector<uint32_t> states =
        m_programFeatures->GetStateBytes(parser, features.extractedHeaders);
    if (states.empty())
    {
        WarnOnce("Model A: the ingress parser extracted no header; the baseline counts one");
    }
    else
    {
        states.erase(states.begin());
    }
    std::vector<std::string> unknown;
    std::vector<LatencyTableFeature> tables =
        m_programFeatures->GetTableFeatures(features.hitTables, &unknown);
    for (const std::string& name : unknown)
    {
        WarnOnce("Model A: the program has no table " + name);
    }
    for (const std::string& name : features.missedTables)
    {
        const LatencyTableFeature* table = m_programFeatures->FindTable(name);
        if (table && table->keyCount == 0)
        {
            continue; // no lookup (see GetTableFeatures())
        }
        // Franco et al. fitted the control term on tables that matched
        WarnOnce("Model A counts the tables that matched; " + name +
                 " was applied without a match and adds nothing");
    }
    double portSpeedBps =
        static_cast<double>(m_switchNetDevice->GetPortDataRate(inPort).GetBitRate());
    IngressLatencyEstimate ingress =
        profile.TofinoIngressLatencyNs(bytes, portSpeedBps, states, tables);
    for (const std::string& warning : ingress.warnings)
    {
        WarnOnce(warning);
    }

    // Model B before and after it: the MAC receive delay, before the pipeline,
    // and the egress up to the start of serialization. The egress delay is
    // fixed, so it can be added before the traffic manager: the frames start
    // on the wire at the same times (doc/latency-model.md).
    double beforeNs = 0;
    double inNs = ingress.TotalNs();
    for (const TargetProfile::MeasuredDelay* delay : {&profile.macRxDelay, &profile.egressDelay})
    {
        if (!delay->given)
        {
            continue;
        }
        (delay == &profile.macRxDelay ? beforeNs : inNs) += delay->meanNs;
        if (delay->lineRateBps > 0 && delay->lineRateBps != portSpeedBps)
        {
            WarnOnce("Model B: " + delay->source + " was measured at another port speed");
        }
    }
    return {Time::FromDouble(beforeNs, Time::NS), Time::FromDouble(inNs, Time::NS)};
}

Time
P4SwitchCore::GetEgressWireTime(uint32_t port, uint32_t frameBytes) const
{
    DataRate rate = m_switchNetDevice->GetPortDataRate(port);
    if (rate.GetBitRate() == 0)
    {
        return Time(0);
    }
    // The frame occupies the port from its first to its last bit on the wire,
    // with what the port's link or device puts around it
    return rate.CalculateBytesTxTime(m_switchNetDevice->GetPortWireBytes(port, frameBytes));
}

bool
P4SwitchCore::ReserveEgress(uint32_t port, Time start, uint32_t frameBytes)
{
    const TargetProfile& profile = *m_targetProfile;
    DataRate rate = m_switchNetDevice->GetPortDataRate(port);
    if (rate.GetBitRate() == 0)
    {
        return true; // not a port of this switch: the device drops the frame
    }
    // After its previous frame, the port needs to be idle for the guard time,
    // at least the gap, and at least as long as its channel stays busy with
    // that frame (CSMA)
    Time idle = std::max({profile.egressGuard,
                          rate.CalculateBytesTxTime(profile.ipgBytes),
                          m_switchNetDevice->GetPortChannelHold(port)});
    auto previous = m_egressFrameEnd.find(port);
    const bool hadFrame = previous != m_egressFrameEnd.end();
    if (hadFrame && start < previous->second + idle)
    {
        m_egressBusyDrops++;
        return false;
    }
    m_egressBookings[port] = {start, hadFrame, hadFrame ? previous->second : Time(0)};
    m_egressFrameEnd[port] = start + GetEgressWireTime(port, frameBytes);
    return true;
}

void
P4SwitchCore::NoteDeparture(uint32_t port, uint32_t frameBytes)
{
    if (!m_targetProfile || m_targetProfile->queueCapacity != 0 ||
        m_switchNetDevice->GetPortDataRate(port).GetBitRate() == 0)
    {
        return;
    }
    // The frame on the wire sets when the port is free again, whatever size it
    // had when the port was booked: the egress may have added or removed headers
    m_egressFrameEnd[port] = Simulator::Now() + GetEgressWireTime(port, frameBytes);
    m_egressBookings.erase(port);
}

void
P4SwitchCore::NoteEgressDrop(uint32_t port)
{
    // The egress runs on a packet when it reaches the egress queues, where its
    // port was booked; a packet that waited there (its port was busy in the
    // device for longer than booked) may not be the one booked last, and keeps
    // the booking
    auto booking = m_egressBookings.find(port);
    if (booking == m_egressBookings.end() || booking->second.start != Simulator::Now())
    {
        return;
    }
    if (booking->second.hadFrame)
    {
        m_egressFrameEnd[port] = booking->second.endBefore;
    }
    else
    {
        m_egressFrameEnd.erase(port);
    }
    m_egressBookings.erase(booking);
}

void
P4SwitchCore::SetTransferBufferSize(uint32_t frames)
{
    m_transferBufferSize = frames;
}

uint32_t
P4SwitchCore::GetTransferBufferSize() const
{
    return m_transferBufferSize;
}

uint32_t
P4SwitchCore::GetTransferBufferLength(uint32_t port) const
{
    auto it = m_transferBuffers.find(port);
    return it == m_transferBuffers.end() ? 0 : static_cast<uint32_t>(it->second.size());
}

bool
P4SwitchCore::PortCanTakePacket(uint32_t port, bool transmitterFree) const
{
    uint32_t waiting = GetTransferBufferLength(port);
    return (transmitterFree && waiting == 0) || waiting < m_transferBufferSize;
}

void
P4SwitchCore::Enqueue(uint32_t egress_port, std::unique_ptr<bm::Packet>&& packet)
{
    EnterPipeline(egress_port, false, std::move(packet));
}

void
P4SwitchCore::EnqueueRecirculation(std::unique_ptr<bm::Packet>&& packet)
{
    EnterPipeline(0, true, std::move(packet));
}

void
P4SwitchCore::ReenterIngress(std::unique_ptr<bm::Packet>&& packet)
{
    NS_FATAL_ERROR("Switch " << m_p4SwitchId
                             << ": this core does not take packets back into its ingress");
}

void
P4SwitchCore::EnterPipeline(uint32_t egress_port,
                            bool toIngress,
                            std::unique_ptr<bm::Packet>&& packet)
{
    CheckPendingSwap(); // a full egress queue, or a busy port without one, drops the packet
    Time now = Simulator::Now();
    // The packet of an ingress pass leaves at the time the target profile
    // gives it (IngressPass); other packets PipelineDelay later
    Time leaves = m_passReleaseSet ? std::max(m_passRelease, now) : now + m_pipelineDelay;
    // The pipeline keeps the order of its packets: none overtakes another
    if (!m_pipelinePackets.empty())
    {
        leaves = std::max(leaves, m_pipelinePackets.back().leaves);
    }
    // Its frame size as far as known before the egress: the frame received,
    // for the packet of an ingress pass
    const uint32_t frameBytes =
        m_passReleaseSet ? m_passBytes : static_cast<uint32_t>(packet->get_data_size());
    if (leaves == now && m_pipelinePackets.empty())
    {
        LeavePipeline(egress_port, toIngress, frameBytes, std::move(packet));
        return;
    }
    m_pipelinePackets.push_back({leaves, egress_port, toIngress, frameBytes, std::move(packet)});
    if (!P4simIsPending(m_pipelineEvent))
    {
        m_pipelineEvent = Simulator::Schedule(m_pipelinePackets.front().leaves - now,
                                              &P4SwitchCore::ReleaseFromPipeline,
                                              this);
    }
}

void
P4SwitchCore::ReleaseFromPipeline()
{
    CheckPendingSwap(); // a full egress queue drops the packet
    Time now = Simulator::Now();
    while (!m_pipelinePackets.empty() && m_pipelinePackets.front().leaves <= now)
    {
        PipelinePacket next = std::move(m_pipelinePackets.front());
        m_pipelinePackets.pop_front();
        LeavePipeline(next.egressPort, next.toIngress, next.frameBytes, std::move(next.packet));
    }
    // EnqueueNow() or ReenterIngress() may have scheduled this again, for a new
    // packet (an egress clone, a recirculated packet's next pass): replace that
    // event with one for the oldest packet.
    Simulator::Cancel(m_pipelineEvent);
    if (!m_pipelinePackets.empty())
    {
        m_pipelineEvent = Simulator::Schedule(m_pipelinePackets.front().leaves - now,
                                              &P4SwitchCore::ReleaseFromPipeline,
                                              this);
    }
}

void
P4SwitchCore::LeavePipeline(uint32_t egress_port,
                            bool toIngress,
                            uint32_t frameBytes,
                            std::unique_ptr<bm::Packet>&& packet)
{
    if (toIngress)
    {
        ReenterIngress(std::move(packet));
        return;
    }
    // A port without a queue takes the frame only if it is free now, when the
    // frame would start on it. This is decided now, not when the packet
    // entered the pipeline: the frames before it on that port have passed the
    // egress by now, and they keep the port busy for their size after it.
    if (m_targetProfile && m_targetProfile->queueCapacity == 0 &&
        !ReserveEgress(egress_port, Simulator::Now(), frameBytes))
    {
        NS_LOG_DEBUG("Switch " << m_p4SwitchId << ": egress port " << egress_port
                               << " busy, frame dropped");
        return;
    }
    EnqueueNow(egress_port, std::move(packet));
}

void
P4SwitchCore::StartIngress()
{
    CheckPendingSwap(); // the ingress may drop the packet
    if (m_ingressServiceTime.IsZero())
    {
        // No rate limit: the pipeline takes the packet at once. A packet that
        // the running pass puts back (resubmit) waits until that pass is over,
        // and the loop below takes it: the stack does not grow with each pass.
        if (m_inIngress)
        {
            return;
        }
        m_inIngress = true;
        while (GetNInputPackets() > 0)
        {
            HandleIngressPipeline();
        }
        m_inIngress = false;
        return;
    }
    if (P4simIsPending(m_ingressEvent))
    {
        return; // the pending ServeIngress() takes it
    }
    // An idle pipeline takes the packet at once, a busy one when it is free
    Time now = Simulator::Now();
    if (now >= m_ingressFreeAt)
    {
        ServeIngress();
    }
    else
    {
        m_ingressEvent =
            Simulator::Schedule(m_ingressFreeAt - now, &P4SwitchCore::ServeIngress, this);
    }
}

void
P4SwitchCore::ServeIngress()
{
    CheckPendingSwap(); // the ingress may drop the packet
    if (GetNInputPackets() == 0)
    {
        return;
    }
    // The pipeline is busy with this packet for one service time
    m_ingressFreeAt = Simulator::Now() + m_ingressServiceTime;
    HandleIngressPipeline();
    if (GetNInputPackets() > 0 && !P4simIsPending(m_ingressEvent))
    {
        m_ingressEvent =
            Simulator::Schedule(m_ingressServiceTime, &P4SwitchCore::ServeIngress, this);
    }
}

bool
P4SwitchCore::CountReentry(const bm::Packet& packet)
{
    // Only the passes at one point in time count: a loop in which time goes on
    // (SwitchRate, PipelineDelay, a busy port) does not stop the simulation
    Time now = Simulator::Now();
    if (now != m_reentryTime)
    {
        m_reentries.clear();
        m_reentryTime = now;
    }
    if (++m_reentries[packet.get_packet_id()] <= MAX_REENTRIES)
    {
        return true;
    }
    NS_LOG_DEBUG("Switch " << m_p4SwitchId << ": packet " << packet.get_packet_id()
                           << " went back into the pipeline " << MAX_REENTRIES
                           << " times at this point in time: dropped");
    WarnOnce("a packet and its copies went back into the pipeline (resubmit, recirculation, "
             "egress clone) " +
             std::to_string(MAX_REENTRIES) +
             " times at one point in time; further copies are dropped. Does the program "
             "pass packets on without end? SwitchRate (resubmit) or PipelineDelay "
             "(recirculation, egress clone) lets each pass take time, without this limit.");
    return false;
}

void
P4SwitchCore::InitializeSwitchFromP4Json(const std::string& jsonPath)
{
    NS_LOG_FUNCTION(this);
    NS_LOG_INFO("Applying p4 json to switch.");
    int status = 0;

    bm::Logger::LogLevel logLevel = ParseBmLogLevel(m_bmLogLevel);
    m_thriftPort = AllocateThriftPort(m_requestedThriftPort, m_p4SwitchId);

    std::cout << "P4 switch " << m_p4SwitchId << " thrift port: " << m_thriftPort << std::endl;

    // The Thrift port is unique among the p4sim processes of this host (see
    // AllocateThriftPort()), so the IPC sockets and the log file named after it
    // are unique too.
    const std::string portStr = std::to_string(m_thriftPort);
    bm::OptionsParser opt_parser;
    opt_parser.config_file_path = jsonPath;
    opt_parser.debugger_addr = "ipc:///tmp/bmv2-" + portStr + "-debug.ipc";
    opt_parser.notifications_addr = "ipc:///tmp/bmv2-" + portStr + "-notifications.ipc";
    if (logLevel != bm::Logger::LogLevel::OFF)
    {
        opt_parser.file_logger = "/tmp/bmv2-" + portStr + "-pipeline.log";
    }
    opt_parser.log_level = logLevel;
    opt_parser.thrift_port = m_thriftPort;
    opt_parser.console_logging = false;

    std::string unsupported = CheckPrimitives(jsonPath);
    if (!unsupported.empty())
    {
        NS_FATAL_ERROR(unsupported);
    }

    // The random numbers of the P4 program follow ns-3's seed and run; the node id
    // and the device index give each switch numbers of its own
    uint64_t run = RngSeedManager::GetRun();
    uint32_t nodeId = 0;
    uint32_t deviceIndex = 0;
    if (Ptr<Node> node = m_switchNetDevice->GetNode())
    {
        nodeId = node->GetId();
        deviceIndex = m_switchNetDevice->GetIfIndex();
    }
    std::seed_seq seed{RngSeedManager::GetSeed(),
                       static_cast<uint32_t>(run),
                       static_cast<uint32_t>(run >> 32),
                       nodeId,
                       deviceIndex};
    m_randomEngine.seed(seed);

    // Initialize the switch, with a device manager without ports (NoPortsDevMgr).
    // BMv2 creates the primitives and externs of the program now (see
    // LoadingRandomEngine()).
    LoadingSwitchScope loading(this);
    status = init_from_options_parser(opt_parser, nullptr, std::make_unique<NoPortsDevMgr>());
    if (status != 0)
    {
        // BMv2 prints the reason to std::cout without flushing it; flush it so
        // the message is not lost, and stop here instead of crashing later on
        // the first packet (the PHV factory is not initialized).
        std::cout.flush();
        NS_FATAL_ERROR("Switch ID " << m_p4SwitchId << ": failed to load P4 JSON " << jsonPath
                                    << " (BMv2 init status " << status << ")");
    }

    if (m_targetProfile &&
        m_targetProfile->ingressModel == TargetProfile::IngressModel::FRANCO_LINEAR)
    {
        NS_ABORT_MSG_IF(!LatencyFeatureCollector::EventsAvailable(),
                        "Switch " << m_p4SwitchId << ": the target profile "
                                  << m_targetProfile->name
                                  << " needs BMv2's pipeline events; this BMv2 was built "
                                     "without its event logger (--disable-elogger)");
        m_programFeatures = std::make_unique<P4LatencyFeatures>();
        std::string error;
        NS_ABORT_MSG_IF(!m_programFeatures->LoadFile(jsonPath, &error),
                        "Switch " << m_p4SwitchId << ": " << error);
    }
    CheckDirectMeters();
    NS_LOG_INFO("P4 json applied successfully.");
}

std::string
P4SwitchCore::CheckPrimitives(const std::string& jsonPath) const
{
    std::map<std::string, std::string> missing = GetMissingPrimitives();
    if (missing.empty())
    {
        return "";
    }
    Json::Value root;
    Json::CharReaderBuilder reader;
    std::string errors;
    std::ifstream config(jsonPath);
    if (!config || !Json::parseFromStream(reader, config, &root, &errors))
    {
        return ""; // BMv2 reports a file that it cannot read
    }
    for (const Json::Value& action : root["actions"])
    {
        for (const Json::Value& primitive : action["primitives"])
        {
            auto it = missing.find(primitive["op"].asString());
            if (it == missing.end())
            {
                continue;
            }
            std::ostringstream message;
            message << "Switch ID " << m_p4SwitchId << ": ";
            const Json::Value& source = primitive["source_info"];
            if (source.isObject())
            {
                message << source["filename"].asString() << " line " << source["line"].asInt()
                        << ": ";
            }
            message << it->first << "() is not supported: " << it->second;
            return message.str();
        }
    }
    return "";
}

std::map<std::string, std::string>
P4SwitchCore::GetMissingPrimitives() const
{
    return {};
}

std::mt19937_64&
P4SwitchCore::GetRandomEngine()
{
    return m_randomEngine;
}

std::mt19937_64&
P4SwitchCore::LoadingRandomEngine()
{
    if (g_loadingSwitch)
    {
        return g_loadingSwitch->m_randomEngine;
    }
    static std::mt19937_64 engine;
    return engine;
}

void
P4SwitchCore::SetBmLogLevel(const std::string& level)
{
    m_bmLogLevel = level;
}

void
P4SwitchCore::SetThriftPort(uint16_t port)
{
    m_requestedThriftPort = port;
}

int
P4SwitchCore::GetThriftPort() const
{
    return m_thriftPort;
}

int
P4SwitchCore::InitFromCommandLineOptions(int argc, char* argv[])
{
    bm::OptionsParser parser;
    parser.parse(argc, argv, m_argParser);

    std::shared_ptr<bm::TransportIface> transport = std::shared_ptr<bm::TransportIface>(
        bm::TransportIface::make_dummy()); // create a dummy transport

    int status = 0;
    if (parser.no_p4)
        status = init_objects_empty(parser.device_id, transport);
    else
        status = init_objects(parser.config_file_path, parser.device_id, transport);
    return status;
}

namespace
{

/// Print an error of a flow table: the file, the line and its command (if
/// given), and the message
void
PrintFlowTableError(const std::string& file,
                    const std::pair<uint32_t, std::string>* command,
                    const std::string& error)
{
    std::cerr << file;
    if (command)
    {
        std::cerr << ":" << command->first << ": " << command->second;
    }
    std::cerr << "\n    " << error << std::endl;
}

} // namespace

void
P4SwitchCore::SetFlowTableLoader(P4SwitchNetDevice::FlowTableLoader loader)
{
    m_flowTableLoader = loader;
}

void
P4SwitchCore::StartThriftServer()
{
    // The server is started once per switch: later calls use it. A second
    // server could not bind the port, and BMv2 would end the process.
    if (m_thriftServerStarted)
    {
        return;
    }
    NS_ABORT_MSG_IF(m_thriftPort == 0,
                    "Switch ID " << m_p4SwitchId
                                 << ": StartThriftServer() before InitializeSwitchFromP4Json()");
    m_thriftServerStarted = true;
    int port = get_runtime_port();
    // The server thread points bm_runtime::processor_ to its processor, registers
    // BMv2's services, and then listens. For the second and later switches of a
    // process, start_server() returns before that, so wait until the server
    // listens (at most 5 s): then the services of this switch are registered
    // after BMv2's, and only to its own processor, never to the server of
    // another switch.
    auto previousProcessor = bm_runtime::processor_;
    bm_runtime::start_server(this, port);
    for (int i = 0; i < 500 && !ServerListens(port); i++)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (ServerListens(port) && bm_runtime::processor_ != previousProcessor)
    {
        GuardThriftServices();
    }
    else
    {
        NS_LOG_WARN("Switch ID: " << m_p4SwitchId
                                  << " Thrift server not started in time, so the commands "
                                     "of the target (e.g. mirroring_add) are not available");
    }
}

bool
P4SwitchCore::IsThriftServerStarted() const
{
    return m_thriftServerStarted;
}

int
P4SwitchCore::LoadFlowTableToSwitch(const std::string& flowTablePath)
{
    NS_LOG_INFO("Loading flow table from: " << flowTablePath);
    if (m_flowTableLoader == P4SwitchNetDevice::FLOW_TABLE_CLI || flowTablePath.empty() ||
        m_thriftCommand.empty())
    {
        return ExecuteCliCommands(flowTablePath);
    }
    std::vector<std::pair<uint32_t, std::string>> commands = ReadFlowTable(flowTablePath);
    if (commands.empty())
    {
        return 0;
    }
    P4FlowTableLoader::Target target = P4FlowTableLoader::TargetOf(*this);
    P4FlowTableLoader loader(get_config(), target);
    std::string command;
    std::string reason = loader.Parse(commands, &command);
    if (!reason.empty())
    {
        // Once per command: a large network may have many such files
        static std::set<std::string> warned;
        if (warned.insert(command).second)
        {
            std::cerr << "P4sim warning: " << flowTablePath << " " << reason << "; "
                      << P4FlowTableLoader::CliName(target.cli)
                      << " runs the whole file (FlowTableLoader)" << std::endl;
        }
        return RunCli(flowTablePath, commands);
    }
    NS_LOG_DEBUG("Switch ID " << m_p4SwitchId << ": " << commands.size()
                              << " flow table commands in the process");
    bool failed =
        loader.Apply(*this, [&](const P4FlowTableLoader::Line& line, const std::string& error) {
            PrintFlowTableError(flowTablePath, &line, error);
        });
    return failed ? 1 : 0;
}

bool
P4SwitchCore::ReportCliErrors(const std::string& file,
                              const std::vector<std::pair<uint32_t, std::string>>& commands,
                              const std::string& output) const
{
    // The CLI prints its prompt before the output of each command, and once more
    // at the end of the commands
    const std::string prompt = "RuntimeCmd: ";
    const std::vector<std::string> signs = {"Error: ", "Invalid ", "*** Unknown syntax"};
    size_t command = 0;
    std::string last;    // the last line of this command that is not empty
    bool errors = false; // whether an error was printed
    auto report = [&](const std::string& error) {
        errors = true;
        PrintFlowTableError(file,
                            (command >= 1 && command <= commands.size()) ? &commands[command - 1]
                                                                         : nullptr,
                            error);
    };

    std::istringstream lines(output);
    for (std::string line; std::getline(lines, line);)
    {
        while (line.rfind(prompt, 0) == 0)
        {
            command++;
            last.clear();
            line.erase(0, prompt.size());
        }
        if (std::any_of(signs.begin(), signs.end(), [&line](const std::string& sign) {
                return line.rfind(sign, 0) == 0;
            }))
        {
            report(line);
        }
        if (!line.empty())
        {
            last = line;
        }
    }
    if (command <= commands.size())
    {
        report(m_thriftCommand +
               (command == 0 ? " failed, the file is skipped"
                             : " stopped here, the rest of the file is skipped") +
               (last.empty() ? "" : ": " + last));
    }
    return errors;
}

int
P4SwitchCore::ExecuteCliCommands(const std::string& commandsFile)
{
    NS_LOG_FUNCTION(this << " Switch ID: " << m_p4SwitchId << " Running CLI commands from "
                         << commandsFile);

    if (m_thriftCommand.empty())
    {
        NS_LOG_ERROR("Thrift command not set for switch ID: " << m_p4SwitchId);
        return 1;
    }

    // Without a flow table the tables keep the entries of the P4 program
    if (commandsFile.empty())
    {
        return 0;
    }
    return RunCli(commandsFile, ReadFlowTable(commandsFile));
}

std::vector<std::pair<uint32_t, std::string>>
P4SwitchCore::ReadFlowTable(const std::string& commandsFile) const
{
    std::vector<std::pair<uint32_t, std::string>> commands; // (line number, command)
    std::ifstream file(commandsFile);
    if (!file || std::filesystem::is_directory(commandsFile))
    {
        NS_FATAL_ERROR("Switch ID " << m_p4SwitchId << ": cannot open the flow table "
                                    << commandsFile);
    }
    // The CLI repeats the last command for an empty line and does not know
    // comments or the byte order mark of UTF-8, so it gets none of them
    uint32_t number = 0;
    for (std::string line; std::getline(file, line);)
    {
        number++;
        if (number == 1 && line.rfind("\xEF\xBB\xBF", 0) == 0)
        {
            line.erase(0, 3);
        }
        size_t start = line.find_first_not_of(" \t\r");
        if (start != std::string::npos && line[start] != '#')
        {
            line.erase(line.find_last_not_of(" \t\r") + 1);
            commands.emplace_back(number, line);
        }
    }
    return commands;
}

int
P4SwitchCore::RunCli(const std::string& commandsFile,
                     const std::vector<std::pair<uint32_t, std::string>>& commands)
{
    std::ostringstream input;
    for (const auto& command : commands)
    {
        input << command.second << "\n";
    }

    StartThriftServer();
    int port = get_runtime_port();

    // The CLI reads the commands from a file in memory, which leaves nothing on the
    // disk if this process is killed. Hosts with vm.memfd_noexec=2 want the flag,
    // and Linux before 6.3 does not know it.
    int fd = memfd_create("p4sim-cli", MFD_NOEXEC_SEAL);
    if (fd < 0 && errno == EINVAL)
    {
        fd = memfd_create("p4sim-cli", 0);
    }
    std::string text = input.str();
    if (fd < 0 || write(fd, text.data(), text.size()) != static_cast<ssize_t>(text.size()) ||
        lseek(fd, 0, SEEK_SET) != 0)
    {
        NS_FATAL_ERROR("Switch ID " << m_p4SwitchId
                                    << ": cannot pass the flow table to the runtime CLI");
    }
    // The encoding lets the CLI read bytes that are not UTF-8: it reads the commands
    // in blocks, so such a byte would end it before the commands above run
    std::string cmd = "PYTHONIOENCODING=utf-8:surrogateescape " + m_thriftCommand +
                      " --thrift-port " + std::to_string(port);
    NS_LOG_DEBUG("Executing CLI command: " << cmd);
    std::string output = RunWithInput(cmd, fd);
    close(fd);
    return ReportCliErrors(commandsFile, commands, output) ? 1 : 0;
}

uint64_t
P4SwitchCore::GetTimeStamp()
{
    return Simulator::Now().GetNanoSeconds() - m_startTimestamp;
}

Ptr<Packet>
P4SwitchCore::ConvertToNs3Packet(std::unique_ptr<bm::Packet>&& bm_packet)
{
    CheckPendingSwap(); // the caller frees the packet once it is sent
    // Create a new ns3::Packet using the data buffer
    char* bm_buf = bm_packet.get()->data();
    size_t len = bm_packet.get()->get_data_size();
    Ptr<Packet> ns_packet = Create<Packet>((uint8_t*)(bm_buf), len);

    return ns_packet;
}

std::unique_ptr<bm::Packet>
P4SwitchCore::ConvertToBmPacket(Ptr<Packet> nsPacket, int inPort)
{
    int len = nsPacket->GetSize();
    uint8_t* pkt_buffer = new uint8_t[len];
    nsPacket->CopyData(pkt_buffer, len);
    bm::PacketBuffer buffer(len + 512, (char*)pkt_buffer, len);
    if (m_arrivalNoted && m_targetProfile)
    {
        m_arrivals[m_packetId] = m_notedArrival;
    }
    m_arrivalNoted = false;
    std::unique_ptr<bm::Packet> bm_packet(
        new_packet_ptr(inPort, m_packetId++, len, std::move(buffer)));
    delete[] pkt_buffer;

    return bm_packet;
}

int
P4SwitchCore::GetAddressIndex(const Address& destination)
{
    auto it = m_addressMap.find(destination);
    if (it != m_addressMap.end())
    {
        return it->second;
    }
    else
    {
        int new_index = m_destinationList.size();
        m_destinationList.push_back(destination);
        m_addressMap[destination] = new_index;
        return new_index;
    }
}

const Address&
P4SwitchCore::GetDestination(int index) const
{
    NS_ASSERT_MSG(index >= 0 && static_cast<size_t>(index) < m_destinationList.size(),
                  "Switch " << m_p4SwitchId << ": no destination address " << index
                            << " (a packet copy whose registers were not set?)");
    return m_destinationList[index];
}

int
P4SwitchCore::receive_(uint32_t port_num, const char* buffer, int len)
{
    NS_LOG_FUNCTION("Deprecated function, using ReceivePacket instead.");
    return 0;
}

void
P4SwitchCore::start_and_return_()
{
    NS_LOG_FUNCTION("Switch begin to start.");
}

void
P4SwitchCore::swap_notify_()
{
    NS_LOG_FUNCTION("P4 switch has been notified of a config swap.");
}

void
P4SwitchCore::ProgramSwapped()
{
}

void
P4SwitchCore::reset_target_state_()
{
    NS_LOG_DEBUG("Resetting simple_switch target-specific state");
    get_component<bm::McSimplePreLAG>()->reset_state();
}

void
P4SwitchCore::AddThriftServices()
{
}

bool
P4SwitchCore::AddMirroringSession(int mirror_id, const MirroringSessionConfig& config)
{
    return m_mirroringSessions->add_session(mirror_id, config);
}

bool
P4SwitchCore::DeleteMirroringSession(int mirror_id)
{
    return m_mirroringSessions->delete_session(mirror_id);
}

bool
P4SwitchCore::GetMirroringSession(int mirror_id, MirroringSessionConfig* config) const
{
    return m_mirroringSessions->get_session(mirror_id, config);
}

void
P4SwitchCore::CheckQueueingMetadata()
{
    // TODO(antonin): add qid in required fields
    bool enq_timestamp_e = field_exists("queueing_metadata", "enq_timestamp");
    bool enq_qdepth_e = field_exists("queueing_metadata", "enq_qdepth");
    bool deq_timedelta_e = field_exists("queueing_metadata", "deq_timedelta");
    bool deq_qdepth_e = field_exists("queueing_metadata", "deq_qdepth");
    if (enq_timestamp_e || enq_qdepth_e || deq_timedelta_e || deq_qdepth_e)
    {
        if (enq_timestamp_e && enq_qdepth_e && deq_timedelta_e && deq_qdepth_e)
        {
            m_enableQueueingMetadata = true;
            return;
        }
        else
        {
            NS_LOG_WARN("Switch ID: "
                        << m_p4SwitchId
                        << " Your JSON input defines some but not all queueing metadata fields");
        }
    }
    else
    {
        NS_LOG_WARN(
            "Switch ID: " << m_p4SwitchId
                          << " Your JSON input does not define any queueing metadata fields");
    }
    m_enableQueueingMetadata = false;
}

void
P4SwitchCore::InitQueueScheduler(size_t capacity, size_t nbQueuesPerPort)
{
    m_queueBufferSize = capacity;
    m_nbQueuesPerPort = nbQueuesPerPort;
    // The output queues of BMv2's simple_switch and psa_switch until
    // SetQueueScheduler() replaces them
    SetQueueScheduler(CreateObject<P4StrictPriorityScheduler>());
}

void
P4SwitchCore::StartQueueScheduler()
{
    ResolveSchedulerFields();
    m_queuesStarted = true;
}

void
P4SwitchCore::SetQueueScheduler(Ptr<P4QueueScheduler> scheduler)
{
    NS_LOG_FUNCTION(this << scheduler);
    NS_ABORT_MSG_IF(!scheduler, "Switch ID " << m_p4SwitchId << ": no queue scheduler");
    NS_ABORT_MSG_IF(m_nbQueuesPerPort == 0,
                    "Switch ID " << m_p4SwitchId << ": this switch has no output queues");
    NS_ABORT_MSG_IF(m_queuesStarted,
                    "Switch ID " << m_p4SwitchId
                                 << ": SetQueueScheduler() after the switch has started");
    scheduler->Configure(m_p4SwitchId, m_queueBufferSize, m_nbQueuesPerPort);
    m_queueScheduler = scheduler;
}

Ptr<P4QueueScheduler>
P4SwitchCore::GetQueueScheduler() const
{
    return m_queueScheduler;
}

const std::vector<std::string>&
P4SwitchCore::GetSchedulerInputFields() const
{
    return m_inputFields;
}

const std::vector<std::string>&
P4SwitchCore::GetSchedulerOutputFields() const
{
    return m_outputFields;
}

void
P4SwitchCore::ResolveSchedulerFields()
{
    const std::string scheduler = m_queueScheduler->GetInstanceTypeId().GetName();
    std::string config; // the program's JSON, read once a field needs it
    auto resolve = [&](const std::vector<P4SchedulerField>& fields,
                       const std::string& kind,
                       std::vector<std::string>* resolved) {
        NS_ABORT_MSG_IF(fields.size() > P4QueueMetadata::MAX_FIELDS,
                        "Switch ID " << m_p4SwitchId << ": " << scheduler << " names "
                                     << fields.size() << " " << kind << " fields, at most "
                                     << P4QueueMetadata::MAX_FIELDS);
        resolved->assign(fields.size(), "");
        for (size_t i = 0; i < fields.size(); i++)
        {
            if (fields[i].name.empty())
            {
                continue;
            }
            if (config.empty())
            {
                config = get_config();
            }
            std::string error =
                FindMetadataField(config, fields[i].name, fields[i].attribute, &(*resolved)[i]);
            NS_ABORT_MSG_IF(!error.empty(),
                            "Switch ID " << m_p4SwitchId << ": " << scheduler << ": " << error);
            NS_LOG_INFO("Switch ID " << m_p4SwitchId << ": " << kind << " field "
                                     << fields[i].attribute << " is " << (*resolved)[i]);
        }
    };
    resolve(m_queueScheduler->GetInputFields(), "input", &m_inputFields);
    resolve(m_queueScheduler->GetOutputFields(), "output", &m_outputFields);
}

std::string
P4SwitchCore::FindMetadataField(const std::string& config,
                                const std::string& name,
                                const std::string& attribute,
                                std::string* field)
{
    // P4c puts the fields of the user metadata into the header "scalars", named
    // "<struct type>.<field>" (meta.rank of a struct metadata_t: metadata_t.rank),
    // next to its temporaries (tmp_0, ...), which have no dot. In a PSA program the
    // ingress and the egress share the fields of a user metadata type. p4c-bm2-psa
    // also puts copies of the PSA standard metadata there
    // (psa_ingress_output_metadata_t.egress_port), which nothing reads or writes:
    // the program uses the headers of those types (psa_ingress_output_metadata).
    Json::Value root;
    Json::CharReaderBuilder reader;
    std::string errors;
    std::istringstream stream(config);
    if (!Json::parseFromStream(reader, stream, &root, &errors))
    {
        return "cannot read the P4 program: " + errors;
    }
    std::string scalarsType;
    std::set<std::string> headerTypes; // the types of the other headers
    for (const Json::Value& header : root["headers"])
    {
        if (header["name"].asString() == "scalars")
        {
            scalarsType = header["header_type"].asString();
        }
        else
        {
            headerTypes.insert(header["header_type"].asString());
        }
    }
    std::vector<std::pair<std::string, int>> matches; // name, bits
    std::string fields;                               // the metadata fields, for the message
    const std::string suffix = "." + name;
    for (const Json::Value& type : root["header_types"])
    {
        if (type["name"].asString() != scalarsType)
        {
            continue;
        }
        for (const Json::Value& f : type["fields"])
        {
            std::string candidate = f[0].asString();
            const size_t dot = candidate.find('.');
            if (dot == std::string::npos)
            {
                continue; // a temporary or padding
            }
            if (headerTypes.count(candidate.substr(0, dot)))
            {
                continue; // a copy of a header's field (PSA standard metadata)
            }
            fields += (fields.empty() ? "" : ", ") + candidate;
            bool endsWith =
                candidate.size() > suffix.size() &&
                candidate.compare(candidate.size() - suffix.size(), suffix.size(), suffix) == 0;
            if (candidate == name || endsWith)
            {
                matches.emplace_back(candidate, f[1].asInt());
            }
        }
    }
    if (matches.empty())
    {
        return "the P4 program has no metadata field \"" + name + "\" for " + attribute +
               "; its metadata fields: " + (fields.empty() ? std::string("none") : fields);
    }
    if (matches.size() > 1)
    {
        std::string names;
        for (const auto& m : matches)
        {
            names += (names.empty() ? "" : ", ") + m.first;
        }
        return "several metadata fields match " + attribute + " \"" + name + "\": " + names +
               "; give the full name";
    }
    if (matches[0].second > 64)
    {
        return "the field " + matches[0].first + " (" + attribute + ") has " +
               std::to_string(matches[0].second) + " bits, at most 64";
    }
    *field = "scalars." + matches[0].first;
    return "";
}
} // namespace ns3