// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

/*
 * Packet tests in the style of p4c's STF files: frames are sent into the ports of
 * one P4 switch, and the frames that leave it are compared with the expected ones.
 *
 * An .stf file has one command per line; '#' starts a comment:
 *   packet <port> <hex>   send this Ethernet frame into the switch on <port>
 *   expect <port> <hex>   this frame leaves the switch on <port>; '*' matches any nibble
 *   mirroring_add <session> <port>   the clones of this mirroring session leave on <port>
 *   mirroring_add_mc <session> <group>   they go to multicast group <group>
 *   register <name> <index> <value>   after the run, register <name>[<index>] holds <value>
 *   counter <name> <index> <packets>   after the run, counter <name>[<index>] has
 *                                      counted <packets> packets (runtime API)
 *   meter_set_rates <name> <index> <rate>:<burst>...   as in simple_switch_CLI: the rates
 *       of meter <name>[<index>] in units per microsecond, the lowest first; the meter
 *       of a direct meter's table entry has the index of the entry (the const entries
 *       of a table have 0, 1, ... in program order)
 *   at <time>   the following frames are sent at <time> microseconds (default 1000)
 * Spaces in <hex> are ignored. Frames of the same time are sent in file order.
 * A test passes if every port sends exactly the frames expected on it, in that
 * order. The switch has three ports, 0 to 2.
 *
 * On v1model, PSA and the pipeline core, these commands of simple_switch_CLI
 * configure multicast:
 *   mc_mgrp_create <group>                       create a multicast group
 *   mc_node_create <rid> <port>... [| <lag>...]  create a node; nodes get the handles 0, 1, ...
 *   mc_node_associate <group> <node handle>      add a node to a group
 *   mc_set_lag_membership <lag> <port>...        set the member ports of a LAG
 */

#include "ns3/core-module.h"
#include "ns3/eth-net-device.h"
#include "ns3/network-module.h"
#include "ns3/p4-core-v1model.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/test.h"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <pthread.h>
#include <sstream>
#include <tuple>
#include <type_traits>

using namespace ns3;

namespace
{

constexpr uint32_t N_PORTS = 3;

/// Whether BMv2's meters take a time source (patches/bmv2-meter-clock.patch),
/// found here apart from P4SwitchCore::DirectMetersCountSimulationTime()
template <typename M, typename = void>
struct MetersTakeTimeSource : std::false_type
{
};

template <typename M>
struct MetersTakeTimeSource<M, std::void_t<decltype(&M::set_time_source)>> : std::true_type
{
};

/// The installed BMv2 has patches/bmv2-meter-clock.patch
constexpr bool METER_CLOCK_PATCH = MetersTakeTimeSource<bm::Meter>::value;

/// A "packet" or "expect" command of an .stf file
struct StfFrame
{
    uint32_t port;
    std::string hex; ///< lower case, no spaces
    int line;
    uint64_t time; ///< "packet": when it is sent, in microseconds
};

/// A "meter_set_rates" command of an .stf file
struct StfMeterRates
{
    std::string name;
    size_t index;
    std::vector<bm::Meter::rate_config_t> rates;
    int line;
};

/// A multicast command of an .stf file, as in simple_switch_CLI
struct StfMcCommand
{
    std::string cmd;
    std::vector<uint32_t> args; ///< the numbers, without the LAGs of mc_node_create
    std::vector<uint32_t> lags; ///< mc_node_create: the LAGs, after '|'
    int line;
};

/// A "register" command of an .stf file: after the run, a register holds a value;
/// also a "counter" command, with the number of packets as the value
struct StfRegister
{
    std::string name;
    uint32_t index;
    uint64_t value;
    int line;
};

/// True if \p frame matches \p expected, in which '*' matches any nibble
bool
Matches(const std::string& expected, const std::string& frame)
{
    if (expected.size() != frame.size())
    {
        return false;
    }
    for (size_t i = 0; i < frame.size(); i++)
    {
        if (expected[i] != '*' && expected[i] != frame[i])
        {
            return false;
        }
    }
    return true;
}

} // namespace

/// Runs p4src/<program>/<stf> on p4src/<program>/<program>_<jsonArch>.json;
/// jsonArch is archName unless given (the pipeline core runs v1model programs)
class StfTestCase : public TestCase
{
  public:
    StfTestCase(const std::string& program,
                const std::string& archName,
                uint32_t arch,
                const std::string& stf,
                const std::string& jsonArch = "")
        : TestCase(archName + ": " + stf),
          m_program(program),
          m_archName(archName),
          m_jsonArch(jsonArch.empty() ? archName : jsonArch),
          m_arch(arch),
          m_stf(stf)
    {
    }

  private:
    void DoRun() override;

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    /// Reads the .stf file; returns an error message, empty on success
    std::string ReadStf(const std::string& path);

    /// Reads the arguments of a multicast command; returns an error message, empty on success
    std::string ReadMcCommand(const std::string& cmd, std::istringstream& words, int line);

    /// Configures the packet replication engine of the switch with the multicast
    /// commands; returns an error message, empty on success
    std::string ApplyMcCommands(Ptr<P4SwitchNetDevice> sw) const;

    /// The host on the frame's port sends it to the switch
    void Send(const StfFrame& frame);

    /// A host received a frame from the switch
    bool Receive(Ptr<NetDevice> host,
                 Ptr<const Packet> packet,
                 uint16_t protocol,
                 const Address& from,
                 const Address& to,
                 NetDevice::PacketType type);

    std::string m_program;
    std::string m_archName;
    std::string m_jsonArch; ///< the JSON is <program>_<jsonArch>.json
    uint32_t m_arch;
    std::string m_stf;
    std::vector<StfMcCommand> m_mcCommands; ///< in file order
    std::vector<StfFrame> m_packets;
    std::vector<StfFrame> m_expects;
    std::vector<StfRegister> m_registers;                           ///< in file order
    std::vector<StfRegister> m_counters;                            ///< in file order
    std::vector<StfMeterRates> m_meterRates;                        ///< in file order
    std::vector<std::pair<uint32_t, uint32_t>> m_mirroringSessions; ///< (session, port)
    std::vector<std::pair<uint32_t, uint32_t>> m_mcMirroringSessions; ///< (session, group)
    std::vector<Ptr<SimpleNetDevice>> m_hosts;        ///< one per switch port
    std::vector<std::string> m_received[N_PORTS]; ///< frames sent by each port, in hex
};

std::string
StfTestCase::ReadStf(const std::string& path)
{
    std::ifstream in(path);
    if (!in)
    {
        return "cannot open " + path;
    }
    std::string line;
    uint64_t time = 1000; // microseconds
    for (int n = 1; std::getline(in, line); n++)
    {
        std::istringstream words(line.substr(0, line.find('#')));
        std::string cmd;
        std::string hex;
        std::string word;
        uint32_t port = 0;
        if (!(words >> cmd))
        {
            continue;
        }
        if (cmd == "mirroring_add")
        {
            uint32_t session = 0;
            if (!(words >> session >> port) || port >= N_PORTS || (words >> word))
            {
                return m_stf + " line " + std::to_string(n) +
                       ": expected 'mirroring_add <session> <port 0-2>'";
            }
            m_mirroringSessions.emplace_back(session, port);
            continue;
        }
        if (cmd == "mirroring_add_mc")
        {
            uint32_t session = 0;
            uint32_t group = 0;
            if (!(words >> session >> group) || (words >> word))
            {
                return m_stf + " line " + std::to_string(n) +
                       ": expected 'mirroring_add_mc <session> <group>'";
            }
            m_mcMirroringSessions.emplace_back(session, group);
            continue;
        }
        if (cmd == "register")
        {
            StfRegister reg{"", 0, 0, n};
            if (!(words >> reg.name >> reg.index >> reg.value) || (words >> word))
            {
                return m_stf + " line " + std::to_string(n) +
                       ": expected 'register <name> <index> <value>'";
            }
            m_registers.push_back(reg);
            continue;
        }
        if (cmd == "counter")
        {
            StfRegister counter{"", 0, 0, n};
            if (!(words >> counter.name >> counter.index >> counter.value) || (words >> word))
            {
                return m_stf + " line " + std::to_string(n) +
                       ": expected 'counter <name> <index> <packets>'";
            }
            m_counters.push_back(counter);
            continue;
        }
        if (cmd == "meter_set_rates")
        {
            StfMeterRates meter{"", 0, {}, n};
            bool valid = static_cast<bool>(words >> meter.name >> meter.index);
            while (valid && words >> word)
            {
                double rate = 0;
                size_t burst = 0;
                char colon = 0;
                std::istringstream config(word);
                valid = (config >> rate >> colon >> burst) && colon == ':' && config.eof();
                meter.rates.push_back(bm::Meter::rate_config_t::make(rate, burst));
            }
            if (!valid || meter.rates.empty())
            {
                return m_stf + " line " + std::to_string(n) +
                       ": expected 'meter_set_rates <name> <index> <rate>:<burst>...'";
            }
            m_meterRates.push_back(meter);
            continue;
        }
        if (cmd == "at")
        {
            if (!(words >> time) || (words >> word))
            {
                return m_stf + " line " + std::to_string(n) + ": expected 'at <microseconds>'";
            }
            continue;
        }
        if (cmd == "mc_mgrp_create" || cmd == "mc_node_create" || cmd == "mc_node_associate" ||
            cmd == "mc_set_lag_membership")
        {
            std::string error = ReadMcCommand(cmd, words, n);
            if (!error.empty())
            {
                return error;
            }
            continue;
        }
        bool valid = (cmd == "packet" || cmd == "expect") && (words >> port) && port < N_PORTS;
        while (words >> word)
        {
            hex += word;
        }
        std::transform(hex.begin(), hex.end(), hex.begin(), ::tolower);
        std::string digits = (cmd == "packet") ? "0123456789abcdef" : "0123456789abcdef*";
        valid = valid && hex.size() >= 28 && hex.size() % 2 == 0 &&
                hex.find_first_not_of(digits) == std::string::npos;
        if (!valid)
        {
            return m_stf + " line " + std::to_string(n) +
                   ": expected 'packet|expect <port 0-2> <Ethernet frame in hex>'";
        }
        (cmd == "packet" ? m_packets : m_expects).push_back({port, hex, n, time});
    }
    return "";
}

std::string
StfTestCase::ReadMcCommand(const std::string& cmd, std::istringstream& words, int line)
{
    StfMcCommand mc{cmd, {}, {}, line};
    bool valid = true;
    bool afterPipe = false;
    std::string word;
    while (words >> word)
    {
        if (word == "|" && cmd == "mc_node_create" && !afterPipe)
        {
            afterPipe = true;
        }
        else if (word.size() <= 9 && word.find_first_not_of("0123456789") == std::string::npos)
        {
            (afterPipe ? mc.lags : mc.args).push_back(std::stoul(word));
        }
        else
        {
            valid = false;
        }
    }
    // The first number is a group, a rid or a LAG. The numbers after it are
    // ports (mc_node_create, mc_set_lag_membership) or a node handle.
    size_t count = mc.args.size();
    bool hasPorts = (cmd == "mc_node_create" || cmd == "mc_set_lag_membership");
    valid = valid && count >= 1 && (hasPorts || count == (cmd == "mc_mgrp_create" ? 1u : 2u));
    for (size_t i = 1; hasPorts && i < count; i++)
    {
        valid = valid && mc.args[i] < bm::McSimplePre::PORT_MAP_SIZE;
    }
    valid = valid && (cmd != "mc_set_lag_membership" || mc.args[0] < bm::McSimplePre::LAG_MAP_SIZE);
    for (uint32_t lag : mc.lags)
    {
        valid = valid && lag < bm::McSimplePre::LAG_MAP_SIZE;
    }
    if (!valid)
    {
        return m_stf + " line " + std::to_string(line) +
               ": expected 'mc_mgrp_create <group>', 'mc_node_create <rid> <port>... [| "
               "<lag>...]', 'mc_node_associate <group> <node handle>' or "
               "'mc_set_lag_membership <lag> <port>...', with ports and LAGs below 512";
    }
    m_mcCommands.push_back(mc);
    return "";
}

std::string
StfTestCase::ApplyMcCommands(Ptr<P4SwitchNetDevice> sw) const
{
    if (m_mcCommands.empty())
    {
        return "";
    }
    // v1model, PSA and the pipeline core have a packet replication engine
    auto pre = sw->GetCore()->get_component<bm::McSimplePreLAG>();
    if (!pre)
    {
        return m_stf + ": the multicast commands need v1model, PSA or the pipeline core";
    }
    for (const StfMcCommand& mc : m_mcCommands)
    {
        bm::McSimplePre::PortMap ports;
        bm::McSimplePre::LagMap lags;
        if (mc.cmd == "mc_node_create" || mc.cmd == "mc_set_lag_membership")
        {
            for (size_t i = 1; i < mc.args.size(); i++)
            {
                ports[mc.args[i]] = true;
            }
        }
        for (uint32_t lag : mc.lags)
        {
            lags[lag] = true;
        }
        bm::McSimplePre::mgrp_hdl_t group = 0;
        bm::McSimplePre::l1_hdl_t node = 0;
        bm::McSimplePre::McReturnCode rc;
        if (mc.cmd == "mc_mgrp_create")
        {
            rc = pre->mc_mgrp_create(mc.args[0], &group);
        }
        else if (mc.cmd == "mc_node_create")
        {
            rc = pre->mc_node_create(mc.args[0], ports, lags, &node);
        }
        else if (mc.cmd == "mc_node_associate")
        {
            // As with simple_switch_CLI, the handle of a group is its ID
            rc = pre->mc_node_associate(mc.args[0], mc.args[1]);
        }
        else
        {
            rc = pre->mc_set_lag_membership(static_cast<bm::McSimplePreLAG::lag_id_t>(mc.args[0]),
                                            ports);
        }
        if (rc != bm::McSimplePre::SUCCESS)
        {
            return m_stf + " line " + std::to_string(mc.line) + ": " + mc.cmd +
                   " failed with code " + std::to_string(rc);
        }
    }
    return "";
}

void
StfTestCase::Send(const StfFrame& frame)
{
    std::vector<uint8_t> bytes(frame.hex.size() / 2);
    for (size_t i = 0; i < bytes.size(); i++)
    {
        bytes[i] = std::stoi(frame.hex.substr(2 * i, 2), nullptr, 16);
    }
    Mac48Address dst;
    Mac48Address src;
    dst.CopyFrom(&bytes[0]);
    src.CopyFrom(&bytes[6]);
    uint16_t type = bytes[12] << 8 | bytes[13];
    Ptr<Packet> payload = Create<Packet>(bytes.data() + 14, bytes.size() - 14);
    m_hosts[frame.port]->SendFrom(payload, src, dst, type);
}

bool
StfTestCase::Receive(Ptr<NetDevice> host,
                     Ptr<const Packet> packet,
                     uint16_t protocol,
                     const Address& from,
                     const Address& to,
                     NetDevice::PacketType type)
{
    // The host device has removed the Ethernet header: put it back
    std::vector<uint8_t> frame(14 + packet->GetSize());
    Mac48Address::ConvertFrom(to).CopyTo(&frame[0]);
    Mac48Address::ConvertFrom(from).CopyTo(&frame[6]);
    frame[12] = protocol >> 8;
    frame[13] = protocol & 0xff;
    packet->CopyData(&frame[14], packet->GetSize());

    std::ostringstream hex;
    for (uint8_t byte : frame)
    {
        hex << std::hex << std::setw(2) << std::setfill('0') << int(byte);
    }
    auto port = std::find(m_hosts.begin(), m_hosts.end(), host) - m_hosts.begin();
    m_received[port].push_back(hex.str());
    return true;
}

void
StfTestCase::DoRun()
{
    SetDataDir(NS_TEST_SOURCEDIR);
    std::string dir = "p4src/" + m_program + "/";
    std::string error = ReadStf(CreateDataDirFilename(dir + m_stf));
    NS_TEST_ASSERT_MSG_EQ(error, "", "Invalid .stf file");
    if (!error.empty())
    {
        return;
    }

    // A switch with N_PORTS ports, each linked to a host device
    Ptr<Node> switchNode = CreateObject<Node>();
    Ptr<Node> hostNode = CreateObject<Node>();
    Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
    sw->SetAttribute("P4SwitchArch", UintegerValue(m_arch));
    sw->SetAttribute(
        "JsonPath",
        StringValue(CreateDataDirFilename(dir + m_program + "_" + m_jsonArch + ".json")));
    sw->SetAttribute("FlowTablePath", StringValue(""));
    sw->SetAttribute("BmLogLevel", StringValue("off"));
    switchNode->AddDevice(sw);
    for (uint32_t i = 0; i < N_PORTS; i++)
    {
        Ptr<SimpleChannel> channel = CreateObject<SimpleChannel>();
        Ptr<SimpleNetDevice> port = CreateObject<SimpleNetDevice>();
        Ptr<SimpleNetDevice> host = CreateObject<SimpleNetDevice>();
        port->SetAddress(Mac48Address::Allocate());
        // The switch sends a frame on a port when the port is
        // free, and a port is busy for the frame's transmission time at this
        // rate. So frames that arrive together wait in the switch's queues.
        port->SetAttribute("DataRate", DataRateValue(DataRate("1Gbps")));
        host->SetAddress(Mac48Address::Allocate());
        port->SetChannel(channel);
        host->SetChannel(channel);
        switchNode->AddDevice(port);
        hostNode->AddDevice(host);
        sw->AddBridgePort(port);
        host->SetPromiscReceiveCallback(MakeCallback(&StfTestCase::Receive, this));
        m_hosts.push_back(host);
    }
    sw->Initialize();
    for (const auto& [session, port] : m_mirroringSessions)
    {
        NS_TEST_ASSERT_MSG_EQ(sw->AddMirroringSession(session, port),
                              true,
                              "Cannot add mirroring session " << session);
    }
    for (const auto& [session, group] : m_mcMirroringSessions)
    {
        NS_TEST_ASSERT_MSG_EQ(sw->AddMulticastMirroringSession(session, group),
                              true,
                              "Cannot add mirroring session " << session);
    }
    error = ApplyMcCommands(sw);
    NS_TEST_ASSERT_MSG_EQ(error, "", "Cannot configure multicast");
    for (const StfMeterRates& meter : m_meterRates)
    {
        NS_TEST_ASSERT_MSG_EQ(
            sw->GetCore()->meter_set_rates(0, meter.name, meter.index, meter.rates),
            bm::Meter::MeterErrorCode::SUCCESS,
            m_stf << " line " << meter.line << ": cannot set the rates of " << meter.name << "["
                  << meter.index << "]");
    }

    // Frames of the same time in file order: frames to the same port queue up
    for (const StfFrame& frame : m_packets)
    {
        Simulator::Schedule(MicroSeconds(frame.time), &StfTestCase::Send, this, frame);
    }
    Simulator::Stop(Seconds(1));
    Simulator::Run();

    for (uint32_t port = 0; port < N_PORTS; port++)
    {
        std::vector<const StfFrame*> expected;
        for (const StfFrame& frame : m_expects)
        {
            if (frame.port == port)
            {
                expected.push_back(&frame);
            }
        }
        const std::vector<std::string>& received = m_received[port];
        for (size_t i = 0; i < std::max(expected.size(), received.size()); i++)
        {
            std::string frame = i < received.size() ? received[i] : "nothing";
            if (i < expected.size())
            {
                NS_TEST_EXPECT_MSG_EQ(Matches(expected[i]->hex, frame),
                                      true,
                                      m_stf << " line " << expected[i]->line << ": port " << port
                                            << " expected " << expected[i]->hex << ", got "
                                            << frame);
            }
            else
            {
                NS_TEST_EXPECT_MSG_EQ(frame, "nothing", "Unexpected frame on port " << port);
            }
        }
    }

    for (const StfRegister& reg : m_registers)
    {
        bm::Data value;
        bool read = sw->GetCore()->register_read(0, reg.name, reg.index, &value) ==
                    bm::Register::RegisterErrorCode::SUCCESS;
        NS_TEST_EXPECT_MSG_EQ(read,
                              true,
                              m_stf << " line " << reg.line << ": cannot read " << reg.name << "["
                                    << reg.index << "]");
        if (read)
        {
            NS_TEST_EXPECT_MSG_EQ(value.get<uint64_t>(),
                                  reg.value,
                                  m_stf << " line " << reg.line << ": " << reg.name << "["
                                        << reg.index << "]");
        }
    }

    for (const StfRegister& counter : m_counters)
    {
        bm::MatchTableAbstract::counter_value_t bytes = 0;
        bm::MatchTableAbstract::counter_value_t packets = 0;
        bool read = sw->GetCore()->read_counters(0, counter.name, counter.index, &bytes, &packets) ==
                    bm::Counter::CounterErrorCode::SUCCESS;
        NS_TEST_EXPECT_MSG_EQ(read,
                              true,
                              m_stf << " line " << counter.line << ": cannot read " << counter.name
                                    << "[" << counter.index << "]");
        if (read)
        {
            NS_TEST_EXPECT_MSG_EQ(packets,
                                  counter.value,
                                  m_stf << " line " << counter.line << ": " << counter.name << "["
                                        << counter.index << "]");
        }
    }
}

/**
 * What loop.stf cannot check about the limit of P4SwitchCore::MAX_REENTRIES:
 * frames that go back into the pipeline without end give one warning per
 * switch, also on the VOQ path; and a loop in which time goes on is no such
 * loop: with PipelineDelay or SwitchRate, each pass takes time, and a frame
 * that goes back more often than the limit still leaves. Mirroring session 5
 * sends the clones to port 1. Host 0 sends two frames of
 * p4src/loop (v1model) at 1 and 2 ms, and at 3 ms one that the program
 * forwards at once. The simulation runs on a thread with a stack of 1 MB:
 * without a rate, the ingress takes a resubmitted packet after the pass that
 * resubmitted it, and an ingress that nested the passes instead would need
 * some 4 MB for 4096 resubmits.
 */
class ReentryTestCase : public TestCase
{
  public:
    /**
     * @param name what the case checks
     * @param attribute an attribute of the switch to set, or empty
     * @param value its value
     * @param etherType 0x9001: the ingress resubmits the two frames, 0x9002:
     *        the egress recirculates them, 0x9003: the egress clones them and
     *        drops them
     * @param times how often each goes back; 0xffff without end
     * @param leave true if the two frames leave the switch, false if it drops them
     */
    ReentryTestCase(const std::string& name,
                    const std::string& attribute,
                    const std::string& value,
                    uint16_t etherType,
                    uint16_t times,
                    bool leave)
        : TestCase("v1model: " + name),
          m_attribute(attribute),
          m_value(value),
          m_etherType(etherType),
          m_times(times),
          m_leave(leave)
    {
    }

  private:
    static constexpr size_t STACK_BYTES = 1 << 20; ///< the stack of the simulation's thread

    void DoRun() override
    {
        pthread_attr_t attributes;
        pthread_attr_init(&attributes);
        pthread_attr_setstacksize(&attributes, STACK_BYTES);
        pthread_t thread;
        int error = pthread_create(
            &thread,
            &attributes,
            [](void* self) -> void* {
                static_cast<ReentryTestCase*>(self)->Simulate();
                return nullptr;
            },
            this);
        pthread_attr_destroy(&attributes);
        NS_TEST_ASSERT_MSG_EQ(error, 0, "Cannot start the thread of the simulation");
        pthread_join(thread, nullptr);
    }

    /// The case, on the thread of DoRun()
    void Simulate()
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<Node> switchNode = CreateObject<Node>();
        Ptr<Node> hostNode = CreateObject<Node>();
        Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
        sw->SetAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_V1MODEL));
        sw->SetAttribute("JsonPath",
                         StringValue(CreateDataDirFilename("p4src/loop/loop_v1model.json")));
        sw->SetAttribute("FlowTablePath", StringValue(""));
        sw->SetAttribute("BmLogLevel", StringValue("off"));
        if (!m_attribute.empty())
        {
            sw->SetAttribute(m_attribute, StringValue(m_value));
        }
        switchNode->AddDevice(sw);
        std::vector<Ptr<SimpleNetDevice>> hosts;
        for (uint32_t i = 0; i < 2; i++)
        {
            Ptr<SimpleChannel> channel = CreateObject<SimpleChannel>();
            Ptr<SimpleNetDevice> port = CreateObject<SimpleNetDevice>();
            Ptr<SimpleNetDevice> host = CreateObject<SimpleNetDevice>();
            port->SetAddress(Mac48Address::Allocate());
            port->SetAttribute("DataRate", DataRateValue(DataRate("1Gbps")));
            host->SetAddress(Mac48Address::Allocate());
            port->SetChannel(channel);
            host->SetChannel(channel);
            switchNode->AddDevice(port);
            hostNode->AddDevice(host);
            sw->AddBridgePort(port);
            hosts.push_back(host);
        }
        hosts[1]->SetPromiscReceiveCallback(MakeCallback(&ReentryTestCase::Receive, this));
        sw->Initialize();
        NS_TEST_ASSERT_MSG_EQ(sw->AddMirroringSession(5, 1),
                              true,
                              "Cannot add mirroring session 5");
        for (uint8_t i = 0; i < 3; i++)
        {
            // How often the frame goes back, then its number
            uint8_t payload[] = {static_cast<uint8_t>(m_times >> 8),
                                 static_cast<uint8_t>(m_times & 0xff),
                                 0,
                                 static_cast<uint8_t>(i + 1)};
            Simulator::Schedule(MilliSeconds(1 + i),
                                &SimpleNetDevice::SendFrom,
                                hosts[0],
                                Create<Packet>(payload, sizeof(payload)),
                                Mac48Address("00:00:00:00:00:00"),
                                Mac48Address("00:00:00:00:00:01"),
                                i < 2 ? m_etherType : 0x9000);
        }

        std::ostringstream captured;
        std::streambuf* stderrBuffer = std::cerr.rdbuf(captured.rdbuf());
        Simulator::Stop(MilliSeconds(50));
        Simulator::Run();
        std::cerr.rdbuf(stderrBuffer);
        Simulator::Destroy(); // on this thread, which created the simulator

        uint32_t warnings = 0;
        const std::string text = captured.str();
        for (size_t at = text.find("went back into the pipeline"); at != std::string::npos;
             at = text.find("went back into the pipeline", at + 1))
        {
            warnings++;
        }
        const uint32_t frames = m_leave ? 3 : 1;
        const uint32_t expectedWarnings = m_leave ? 0 : 1;
        NS_TEST_EXPECT_MSG_EQ(m_received, frames, "Frames that reached host 1");
        NS_TEST_EXPECT_MSG_EQ(warnings,
                              expectedWarnings,
                              "Warnings about a packet that goes back without end; stderr:\n"
                                  << text);
    }

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    bool Receive(Ptr<NetDevice>,
                 Ptr<const Packet>,
                 uint16_t,
                 const Address&,
                 const Address&,
                 NetDevice::PacketType)
    {
        m_received++;
        return true;
    }

    std::string m_attribute; ///< an attribute of the switch, or empty
    std::string m_value;     ///< its value
    uint16_t m_etherType;    ///< the EtherType of the two frames
    uint16_t m_times;        ///< how often each goes back
    bool m_leave;            ///< the two frames leave the switch
    uint32_t m_received{0};  ///< the frames that reached host 1
};

/**
 * The ingress port of a frame from a host on a switched-Ethernet port: the .stf
 * files send their frames through bridge ports. Each of three hosts, one per
 * port, sends a broadcast frame that is not IPv4, which p4src/forward sends on
 * by its ingress port, 0 -> 1 -> 2 -> 0: each host gets the frame of the host
 * before it.
 */
class SwitchedPortTestCase : public TestCase
{
  public:
    SwitchedPortTestCase(const std::string& archName, uint32_t arch, const std::string& jsonArch)
        : TestCase(archName + ": a frame from a host on a switched-Ethernet port enters on that "
                              "port"),
          m_jsonArch(jsonArch),
          m_arch(arch)
    {
    }

  private:
    void DoRun() override;

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    /// Host \p host received a frame from \p from
    bool Receive(uint32_t host,
                 Ptr<NetDevice> device,
                 Ptr<const Packet> packet,
                 uint16_t protocol,
                 const Address& from)
    {
        m_received[host].push_back(Mac48Address::ConvertFrom(from));
        return true;
    }

    std::string m_jsonArch;
    uint32_t m_arch;
    std::vector<Mac48Address> m_received[N_PORTS]; ///< the sources of each host's frames
};

void
SwitchedPortTestCase::DoRun()
{
    SetDataDir(NS_TEST_SOURCEDIR);
    Ptr<Node> switchNode = CreateObject<Node>();
    Ptr<Node> hostNode = CreateObject<Node>();
    Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
    sw->SetAttribute("P4SwitchArch", UintegerValue(m_arch));
    sw->SetAttribute(
        "JsonPath",
        StringValue(CreateDataDirFilename("p4src/forward/forward_" + m_jsonArch + ".json")));
    sw->SetAttribute("FlowTablePath", StringValue(""));
    switchNode->AddDevice(sw);
    std::vector<Ptr<SwitchedEthernetHostDevice>> hosts;
    for (uint32_t i = 0; i < N_PORTS; i++)
    {
        Ptr<SwitchedEthernetChannel> channel = CreateObject<SwitchedEthernetChannel>();
        sw->Attach(channel);
        Ptr<SwitchedEthernetHostDevice> host = CreateObject<SwitchedEthernetHostDevice>();
        host->SetAddress(Mac48Address(("00:00:00:00:00:1" + std::to_string(i)).c_str()));
        hostNode->AddDevice(host);
        host->Attach(channel);
        host->SetReceiveCallback(MakeCallback(&SwitchedPortTestCase::Receive, this).Bind(i));
        hosts.push_back(host);
    }
    sw->Initialize();

    for (uint32_t i = 0; i < N_PORTS; i++)
    {
        Simulator::Schedule(MilliSeconds(1 + i), [host = hosts[i]]() {
            host->Send(Create<Packet>(46), Mac48Address::GetBroadcast(), 0x88b5);
        });
    }
    Simulator::Stop(Seconds(1));
    Simulator::Run();

    for (uint32_t i = 0; i < N_PORTS; i++)
    {
        uint32_t from = (i + N_PORTS - 1) % N_PORTS;
        NS_TEST_EXPECT_MSG_EQ(m_received[i].size(), 1u, "Host " << i << " should get one frame");
        if (!m_received[i].empty())
        {
            NS_TEST_EXPECT_MSG_EQ(m_received[i][0],
                                  Mac48Address::ConvertFrom(hosts[from]->GetAddress()),
                                  "Host " << i << " should get the frame of host " << from);
        }
    }
}

/**
 * random() follows ns-3's seed and run: a run gives the same numbers every time,
 * another run gives others. Each switch draws from its own engine: a second
 * switch, even one created during the simulation, neither changes the numbers
 * of the first nor repeats them. Each switch gets two frames, and its program
 * writes a 32-bit random() into their source MAC (op 4 of p4src/primitives).
 */
class RandomSeedTestCase : public TestCase
{
  public:
    RandomSeedTestCase()
        : TestCase("v1model: random() follows ns-3's seed and run, one engine per switch")
    {
    }

  private:
    /// The source MACs of the frames that leave port 1 of each switch
    struct Numbers
    {
        std::vector<std::string> first;  ///< of the switch that is there from the start
        std::vector<std::string> second; ///< of the switch created during the simulation
    };

    void DoRun() override
    {
        uint64_t oldRun = RngSeedManager::GetRun();
        Numbers first = Run(1, false);
        Numbers other = Run(2, false);
        Numbers again = Run(1, false);
        Numbers withSecond = Run(1, true);
        RngSeedManager::SetRun(oldRun);

        NS_TEST_ASSERT_MSG_EQ(first.first.size(), 2, "The switch must forward both frames");
        NS_TEST_EXPECT_MSG_NE(first.first[0],
                              first.first[1],
                              "The two frames must get different numbers");
        NS_TEST_EXPECT_MSG_EQ((again.first == first.first),
                              true,
                              "Run 1 must give the same numbers again");
        NS_TEST_EXPECT_MSG_EQ((other.first == first.first), false, "Run 2 must give other numbers");
        NS_TEST_EXPECT_MSG_EQ((withSecond.first == first.first),
                              true,
                              "A switch created during the simulation must not change the "
                              "numbers of another switch");
        NS_TEST_ASSERT_MSG_EQ(withSecond.second.size(),
                              2,
                              "The second switch must forward both frames");
        NS_TEST_EXPECT_MSG_EQ((withSecond.second == withSecond.first),
                              false,
                              "Each switch must draw its own numbers");
    }

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    /// Record the source MAC of a frame in \p sources
    static bool Record(std::vector<std::string>* sources,
                       Ptr<NetDevice> host,
                       Ptr<const Packet> packet,
                       uint16_t protocol,
                       const Address& from,
                       const Address& to,
                       NetDevice::PacketType type)
    {
        std::ostringstream source;
        source << Mac48Address::ConvertFrom(from);
        sources->push_back(source.str());
        return true;
    }

    /**
     * A switch on a new node, with a host on each of its two ports (on another new
     * node). The frames that leave port 1 are recorded in \p sources.
     * @return the host on port 0
     */
    Ptr<SimpleNetDevice> AddSwitch(std::vector<std::string>* sources, Ptr<P4SwitchNetDevice>& sw)
    {
        Ptr<Node> switchNode = CreateObject<Node>();
        Ptr<Node> hostNode = CreateObject<Node>();
        sw = CreateObject<P4SwitchNetDevice>();
        sw->SetAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_V1MODEL));
        sw->SetAttribute(
            "JsonPath",
            StringValue(CreateDataDirFilename("p4src/primitives/primitives_v1model.json")));
        sw->SetAttribute("FlowTablePath", StringValue(""));
        switchNode->AddDevice(sw);
        std::vector<Ptr<SimpleNetDevice>> hosts;
        for (uint32_t i = 0; i < 2; i++)
        {
            Ptr<SimpleChannel> channel = CreateObject<SimpleChannel>();
            Ptr<SimpleNetDevice> port = CreateObject<SimpleNetDevice>();
            Ptr<SimpleNetDevice> host = CreateObject<SimpleNetDevice>();
            port->SetAddress(Mac48Address::Allocate());
            port->SetAttribute("DataRate", DataRateValue(DataRate("1Gbps")));
            host->SetAddress(Mac48Address::Allocate());
            port->SetChannel(channel);
            host->SetChannel(channel);
            switchNode->AddDevice(port);
            hostNode->AddDevice(host);
            sw->AddBridgePort(port);
            hosts.push_back(host);
        }
        hosts[1]->SetPromiscReceiveCallback(MakeBoundCallback(&Record, sources));
        return hosts[0];
    }

    /// Send two frames from \p host, \p delay from now and 1 ms later
    static void SendTwo(Ptr<SimpleNetDevice> host, Time delay)
    {
        for (int i = 0; i < 2; i++)
        {
            uint8_t payload[] = {0, 0, 0, 4};
            Simulator::Schedule(delay + MilliSeconds(i),
                                &SimpleNetDevice::SendFrom,
                                host,
                                Create<Packet>(payload, sizeof(payload)),
                                Mac48Address("00:00:00:00:00:00"),
                                Mac48Address("00:00:00:00:00:01"),
                                0x9004);
        }
    }

    /**
     * Run a simulation with ns-3's run \p run. The first switch gets its frames at
     * 1 and 2 ms. With \p secondSwitch, a second switch and its nodes are created at
     * 1.5 ms, between these frames, and get frames at 3 and 4 ms.
     */
    Numbers Run(uint64_t run, bool secondSwitch)
    {
        RngSeedManager::SetRun(run);
        SetDataDir(NS_TEST_SOURCEDIR);
        Numbers numbers;
        Ptr<P4SwitchNetDevice> sw;
        SendTwo(AddSwitch(&numbers.first, sw), MilliSeconds(1));
        sw->Initialize();
        if (secondSwitch)
        {
            Simulator::Schedule(MicroSeconds(1500), [this, &numbers]() {
                Ptr<P4SwitchNetDevice> sw2;
                SendTwo(AddSwitch(&numbers.second, sw2), MicroSeconds(1500));
                sw2->Initialize();
            });
        }
        Simulator::Stop(Seconds(1));
        Simulator::Run();
        Simulator::Destroy();
        return numbers;
    }
};

/**
 * A switch whose program has a direct meter warns once on stderr, naming the
 * meter, if the meter counts wall-clock time: with a BMv2 that lacks
 * patches/bmv2-meter-clock.patch. With the patch it does not warn, and a
 * program without a direct meter never does. One switch loads p4src/primitives
 * (direct meter MyIngress.policer), one p4src/forward (none), and one swaps
 * from p4src/forward to p4src/primitives.
 * P4SwitchCore::DirectMetersCountSimulationTime() must find the patch where
 * this test does (METER_CLOCK_PATCH).
 */
class DirectMeterWarningTestCase : public TestCase
{
  public:
    DirectMeterWarningTestCase()
        : TestCase("v1model: a direct meter that counts wall-clock time warns once per switch "
                   "(also after a swap), one that counts simulation time does not")
    {
    }

  private:
    /// A switch with one port that loads \p json
    Ptr<P4SwitchNetDevice> AddSwitch(const std::string& json, bool enableSwap)
    {
        Ptr<Node> node = CreateObject<Node>();
        Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
        sw->SetAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_V1MODEL));
        sw->SetAttribute("JsonPath", StringValue(CreateDataDirFilename(json)));
        sw->SetAttribute("FlowTablePath", StringValue(""));
        sw->SetAttribute("EnableSwap", BooleanValue(enableSwap));
        node->AddDevice(sw);
        Ptr<SimpleChannel> channel = CreateObject<SimpleChannel>();
        Ptr<SimpleNetDevice> port = CreateObject<SimpleNetDevice>();
        port->SetAddress(Mac48Address::Allocate());
        port->SetChannel(channel);
        node->AddDevice(port);
        sw->AddBridgePort(port);
        sw->Initialize();
        return sw;
    }

    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        const std::string primitives = "p4src/primitives/primitives_v1model.json";
        std::ifstream file(CreateDataDirFilename(primitives));
        std::stringstream newProgram;
        newProgram << file.rdbuf();

        std::ostringstream captured;
        std::streambuf* stderrBuffer = std::cerr.rdbuf(captured.rdbuf());
        AddSwitch(primitives, false);
        AddSwitch("p4src/forward/forward_v1model.json", false);
        // The third swaps from p4src/forward to p4src/primitives
        P4SwitchCore* core = AddSwitch("p4src/forward/forward_v1model.json", true)->GetCore();
        bool loaded = core->load_new_config(newProgram.str()) == bm::RuntimeInterface::SUCCESS;
        bool swapped = core->swap_configs() == bm::RuntimeInterface::SUCCESS;
        std::cerr.rdbuf(stderrBuffer);
        NS_TEST_ASSERT_MSG_EQ(loaded, true, "load_new_config failed");
        NS_TEST_ASSERT_MSG_EQ(swapped, true, "swap_configs failed");

        const std::string text = captured.str();
        const std::string warning = "counts wall-clock time";
        size_t warnings = 0;
        for (size_t at = text.find(warning); at != std::string::npos;
             at = text.find(warning, at + 1))
        {
            warnings++;
        }
        NS_TEST_EXPECT_MSG_EQ(P4SwitchCore::DirectMetersCountSimulationTime(),
                              METER_CLOCK_PATCH,
                              "P4SwitchCore must find the time source of BMv2's meters");
        bool wallClock = !METER_CLOCK_PATCH;
        size_t expected = wallClock ? 2 : 0; // the first and the third switch
        NS_TEST_EXPECT_MSG_EQ(warnings, expected, "Warnings on stderr: \"" << text << "\"");
        if (wallClock)
        {
            NS_TEST_EXPECT_MSG_NE(text.find("the direct meter MyIngress.policer "),
                                  std::string::npos,
                                  "The warning must name the meter: \"" << text << "\"");
        }
    }

    void DoTeardown() override
    {
        Simulator::Destroy();
    }
};

/// Every architecture runs the same program, p4src/forward, with the same .stf
/// files (the pipeline core runs forward_v1model); p4src/drop checks mark_to_drop()
/// in the ingress and in the egress on v1model and the pipeline core; p4src/priority checks the
/// priority queues of v1model, p4src/resubmit and p4src/recirculate its resubmit and recirculation,
/// p4src/clone its clones (also to a multicast group), p4src/primitives digest(), hash() with max
/// 0, random() with lo > hi and the clock of meters, p4src/lag the LAG member that its multicast
/// picks, and p4src/bounds register, counter and meter indices out of bounds and a frame that
/// truncate() makes shorter than an Ethernet header. The pipeline core runs the resubmit,
/// recirculation, clone and LAG programs too; without egress queues, its egress clones and
/// recirculated frames leave in another order (*_pipeline.stf)
static class P4PacketTestSuite : public TestSuite
{
  public:
    P4PacketTestSuite()
        : TestSuite("p4-packet", TestSuite::Type::UNIT)
    {
        // (test name, architecture, the JSON's architecture)
        const std::vector<std::tuple<std::string, uint32_t, std::string>> archs = {
            {"v1model", P4SWITCH_ARCH_V1MODEL, "v1model"},
            {"pna", P4NIC_ARCH_PNA, "pna"},
            {"psa", P4SWITCH_ARCH_PSA, "psa"},
            {"pipeline", P4SWITCH_ARCH_PIPELINE, "v1model"},
        };
        for (const auto& [name, arch, json] : archs)
        {
            for (const char* stf : {"ipv4.stf", "drop.stf", "ports.stf"})
            {
                AddTestCase(new StfTestCase("forward", name, arch, stf, json), P4SIM_TEST_QUICK);
            }
            AddTestCase(new SwitchedPortTestCase(name, arch, json), P4SIM_TEST_QUICK);
        }
        AddTestCase(new StfTestCase("drop", "v1model", P4SWITCH_ARCH_V1MODEL, "mark_to_drop.stf"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("drop",
                                    "pipeline",
                                    P4SWITCH_ARCH_PIPELINE,
                                    "mark_to_drop.stf",
                                    "v1model"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("priority", "v1model", P4SWITCH_ARCH_V1MODEL, "priority.stf"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("resubmit", "v1model", P4SWITCH_ARCH_V1MODEL, "resubmit.stf"),
                    P4SIM_TEST_QUICK);
        AddTestCase(
            new StfTestCase("recirculate", "v1model", P4SWITCH_ARCH_V1MODEL, "recirculate.stf"),
            P4SIM_TEST_QUICK);
        // A frame that goes back into the pipeline without end is dropped after
        // P4SwitchCore::MAX_REENTRIES times at one point in time
        AddTestCase(new StfTestCase("loop", "v1model", P4SWITCH_ARCH_V1MODEL, "loop.stf"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("loop", "psa", P4SWITCH_ARCH_PSA, "loop_psa.stf"),
                    P4SIM_TEST_QUICK);
        const std::vector<
            std::tuple<std::string, std::string, std::string, uint16_t, uint16_t, bool>>
            reentries = {
                {"frames resubmitted without end: dropped, one warning",
                 "",
                 "",
                 0x9001,
                 0xffff,
                 false},
                {"frames recirculated without end: dropped, one warning",
                 "",
                 "",
                 0x9002,
                 0xffff,
                 false},
                {"frames recirculated without end on the VOQ path: dropped, one warning",
                 "EnableVoqFabric",
                 "true",
                 0x9002,
                 0xffff,
                 false},
                {"with PipelineDelay, frames recirculated 5000 times leave",
                 "PipelineDelay",
                 "1us",
                 0x9002,
                 5000,
                 true},
                {"with SwitchRate, frames resubmitted 5000 times leave",
                 "SwitchRate",
                 "1000000",
                 0x9001,
                 5000,
                 true},
                {"frames cloned at the egress and dropped without end: no clone left, one "
                 "warning",
                 "",
                 "",
                 0x9003,
                 0xffff,
                 false},
                {"frames cloned at the egress and dropped without end on the VOQ path: no clone "
                 "left, one warning",
                 "EnableVoqFabric",
                 "true",
                 0x9003,
                 0xffff,
                 false},
                {"with PipelineDelay, frames cloned at the egress 5000 times leave",
                 "PipelineDelay",
                 "1us",
                 0x9003,
                 5000,
                 true},
            };
        for (const auto& [name, attribute, value, etherType, times, leave] : reentries)
        {
            AddTestCase(new ReentryTestCase(name, attribute, value, etherType, times, leave),
                        P4SIM_TEST_QUICK);
        }
        AddTestCase(new StfTestCase("clone", "v1model", P4SWITCH_ARCH_V1MODEL, "clone.stf"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("clone", "v1model", P4SWITCH_ARCH_V1MODEL, "clone_mc.stf"),
                    P4SIM_TEST_QUICK);
        // PSA clones and mirroring sessions
        AddTestCase(new StfTestCase("clone", "psa", P4SWITCH_ARCH_PSA, "clone_psa.stf"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("clone", "psa", P4SWITCH_ARCH_PSA, "clone_psa_mc.stf"),
                    P4SIM_TEST_QUICK);
        // The externs Counter, Meter, Hash, InternetChecksum and Random
        AddTestCase(new StfTestCase("externs", "psa", P4SWITCH_ARCH_PSA, "psa.stf"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("externs", "pna", P4NIC_ARCH_PNA, "pna.stf"), P4SIM_TEST_QUICK);
        AddTestCase(
            new StfTestCase("primitives", "v1model", P4SWITCH_ARCH_V1MODEL, "primitives.stf"),
            P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("primitives", "v1model", P4SWITCH_ARCH_V1MODEL, "meter.stf"),
                    P4SIM_TEST_QUICK);
        // A direct meter counts simulation time only with patches/bmv2-meter-clock.patch;
        // without it, the switch warns
        if (METER_CLOCK_PATCH)
        {
            AddTestCase(
                new StfTestCase("primitives", "v1model", P4SWITCH_ARCH_V1MODEL, "direct_meter.stf"),
                P4SIM_TEST_QUICK);
            // The pipeline core runs BMv2's match tables too
            AddTestCase(new StfTestCase("primitives",
                                        "pipeline",
                                        P4SWITCH_ARCH_PIPELINE,
                                        "direct_meter.stf",
                                        "v1model"),
                        P4SIM_TEST_QUICK);
        }
        AddTestCase(new DirectMeterWarningTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new RandomSeedTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("lag", "v1model", P4SWITCH_ARCH_V1MODEL, "lag.stf"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("bounds", "v1model", P4SWITCH_ARCH_V1MODEL, "bounds.stf"),
                    P4SIM_TEST_QUICK);
        AddTestCase(new StfTestCase("bounds", "v1model", P4SWITCH_ARCH_V1MODEL, "truncate.stf"),
                    P4SIM_TEST_QUICK);
        // The timestamps and the parser error that the switch writes for the program
        AddTestCase(new StfTestCase("metadata", "v1model", P4SWITCH_ARCH_V1MODEL, "timestamps.stf"),
                    P4SIM_TEST_QUICK);
        // The pipeline core: multicast, clones, resubmit and recirculation
        // (the v1model programs), and a program that passes a frame without end
        for (const auto& [program, stf] : std::vector<std::pair<std::string, std::string>>{
                 {"resubmit", "resubmit.stf"},
                 {"recirculate", "recirculate_pipeline.stf"},
                 {"clone", "clone_pipeline.stf"},
                 {"clone", "clone_mc_pipeline.stf"},
                 {"clone", "clone_loop_pipeline.stf"},
                 {"lag", "lag.stf"},
             })
        {
            AddTestCase(
                new StfTestCase(program, "pipeline", P4SWITCH_ARCH_PIPELINE, stf, "v1model"),
                P4SIM_TEST_QUICK);
        }
    }
} g_p4PacketTestSuite;
