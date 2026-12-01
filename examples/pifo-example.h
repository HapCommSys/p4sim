/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * \file
 * The network of the PIFO examples (p4-pifo-stfq, p4-pifo-las, p4-pifo-edf):
 * hosts on one P4 switch, all links 1 Gbps except the one to the last host, the
 * bottleneck, of 100 Mbps.
 *
 *   host0 ──1 Gbps──┐
 *   ...              ├── P4 switch ──100 Mbps──> last host
 *   host(n-2) ──────┘
 *
 * A network can serve the ranks that its P4 program computes in four ways
 * (RankScheduler); p4-pifo-las and p4-pifo-edf build one network for each, side
 * by side in one simulation, and give them the same traffic.
 */

#ifndef P4SIM_PIFO_EXAMPLE_H
#define P4SIM_PIFO_EXAMPLE_H

#include "example-check.h"

#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/format-utils.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"
#include "ns3/p4-core-v1model.h"
#include "ns3/p4-helper.h"
#include "ns3/p4-switch-core.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/switched-ethernet-helper.h"

#include <string>

namespace p4sim_example
{

/// How a switch serves the ranks of the P4 program
struct RankScheduler
{
    const char* name;           ///< as printed
    const char* queueScheduler; ///< the device attribute QueueScheduler
    /// The program's register approximation: 0 none, 1 SP-PIFO on the 8 priority
    /// queues, 2 AIFO on one FIFO (examples/p4src/pifo_approx)
    uint8_t approximation;
};

/// The four ways of p4-pifo-las and p4-pifo-edf
const RankScheduler RANK_SCHEDULERS[] = {
    {"FIFO", "ns3::P4StrictPriorityScheduler", 0},    // all packets in queue 0
    {"SP-PIFO", "ns3::P4StrictPriorityScheduler", 1}, // ranks to 8 priority queues
    {"AIFO", "ns3::P4StrictPriorityScheduler", 2},    // ranks decide what enters queue 0
    {"PIFO", "ns3::P4PifoScheduler", 0},              // one PIFO per port
};

/// The hosts and the switch
struct PifoNetwork
{
    RankScheduler scheduler;                ///< how the switch serves the ranks
    ns3::NodeContainer hosts;               ///< the last one is behind the bottleneck
    ns3::Ipv4InterfaceContainer interfaces; ///< their addresses, 10.1.1.1 on
    ns3::Ptr<ns3::P4SwitchNetDevice> sw;    ///< the switch
};

/// Write \p value into entry \p index of register \p name, declared outside the
/// controls of the program
inline void
WriteP4Register(ns3::Ptr<ns3::P4SwitchNetDevice> sw,
                const std::string& name,
                size_t index,
                uint64_t value)
{
    auto rc = sw->GetCore()->register_write(0, name, index, bm::Data(value));
    NS_ABORT_MSG_IF(rc != bm::Register::RegisterErrorCode::SUCCESS,
                    "cannot write register " << name << "[" << index << "]");
}

/// Entry \p index of register \p name, declared outside the controls of the
/// program; a register that the program does not have ends the run, so that a
/// renamed register cannot pass as zero
inline uint64_t
ReadP4Register(ns3::Ptr<ns3::P4SwitchNetDevice> sw, const std::string& name, size_t index)
{
    bm::Data value;
    auto rc = sw->GetCore()->register_read(0, name, index, &value);
    NS_ABORT_MSG_IF(rc != bm::Register::RegisterErrorCode::SUCCESS,
                    "cannot read register " << name << "[" << index << "]");
    return value.get<uint64_t>();
}

/// Build \p nHosts hosts on a switch with the P4 program
/// examples/p4src/<\p name>/<\p name>.json and its flowtable_0.txt, links with
/// \p delay; the switch loads the program now and, for SP-PIFO or AIFO, the
/// example writes the program's register approximation
inline PifoNetwork
BuildPifoNetwork(const std::string& name,
                 uint32_t nHosts,
                 const RankScheduler& scheduler,
                 ns3::Time delay)
{
    using namespace ns3;
    PifoNetwork net;
    net.scheduler = scheduler;
    std::string dir = GetP4ExamplePath() + "/" + name;
    net.hosts.Create(nHosts);
    Ptr<Node> switchNode = CreateObject<Node>();

    P4Helper p4;
    p4.SetDeviceAttribute("JsonPath", StringValue(dir + "/" + name + ".json"));
    p4.SetDeviceAttribute("FlowTablePath", StringValue(dir + "/flowtable_0.txt"));
    p4.SetDeviceAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_V1MODEL));
    p4.SetDeviceAttribute("QueueScheduler", StringValue(scheduler.queueScheduler));
    net.sw = DynamicCast<P4SwitchNetDevice>(p4.Install(switchNode).Get(0));

    SwitchedEthernetHelper eth;
    eth.SetChannelAttribute("DataRate", StringValue("1Gbps"));
    eth.SetChannelAttribute("Delay", TimeValue(delay));
    NetDeviceContainer devices = eth.Install(net.sw, net.hosts);
    net.sw->GetPortChannel(nHosts - 1)
        ->SetAttribute("DataRate", DataRateValue(DataRate("100Mbps")));

    InternetStackHelper internet;
    internet.Install(net.hosts);
    // Every network has the same addresses, and the same flow table: they are
    // separate, so ns-3 may give out the addresses again
    Ipv4AddressGenerator::Reset();
    Ipv4AddressHelper ipv4;
    ipv4.SetBase("10.1.1.0", "255.255.255.0");
    net.interfaces = ipv4.Assign(devices);

    // The P4 programs forward IPv4 only, so ARP requests would go nowhere: fill
    // the ARP caches of the hosts with each other's addresses
    const Ipv4InterfaceContainer& ifs = net.interfaces;
    for (uint32_t i = 0; i < ifs.GetN(); i++)
    {
        auto [ipv4i, ifIndex] = ifs.Get(i);
        Ptr<ArpCache> cache =
            DynamicCast<Ipv4L3Protocol>(ipv4i)->GetInterface(ifIndex)->GetArpCache();
        for (uint32_t j = 0; j < ifs.GetN(); j++)
        {
            if (i != j)
            {
                ArpCache::Entry* entry = cache->Add(ifs.GetAddress(j));
                entry->SetMacAddress(
                    ifs.Get(j).first->GetNetDevice(ifs.Get(j).second)->GetAddress());
                entry->MarkPermanent();
            }
        }
    }
    net.sw->Initialize();
    if (scheduler.approximation != 0)
    {
        WriteP4Register(net.sw, "approximation", 0, scheduler.approximation);
    }
    return net;
}

/// Packets that the queues of the switch dropped because they were full
inline uint64_t
QueueDrops(const PifoNetwork& net)
{
    return net.sw->GetV1ModelCore()->GetQueueScheduler()->GetDrops();
}

/// Packets that AIFO's ingress dropped at port \p port (0 without AIFO)
inline uint64_t
AifoDrops(const PifoNetwork& net, uint32_t port)
{
    return net.scheduler.approximation == 2 ? ReadP4Register(net.sw, "aifo_drops", port) : 0;
}

/// Sends UDP packets of 1000 bytes with random times between them (Poisson
/// arrivals) and counts them in \p sent
class PoissonSource : public ns3::Application
{
  public:
    static constexpr uint32_t PACKET_SIZE = 1000; ///< bytes, UDP payload

    /// \p stream: the random stream of the times between the packets
    PoissonSource(const ns3::Address& to, ns3::DataRate rate, int64_t stream, uint64_t* sent)
        : m_to(to),
          m_meanInterval(rate.CalculateBytesTxTime(PACKET_SIZE)),
          m_sent(sent),
          m_interval(ns3::CreateObject<ns3::ExponentialRandomVariable>())
    {
        m_interval->SetStream(stream);
    }

  private:
    void StartApplication() override
    {
        using namespace ns3;
        m_socket = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
        m_socket->Connect(m_to);
        ScheduleNext();
    }

    void StopApplication() override
    {
        m_next.Cancel();
        m_socket->Close();
    }

    void ScheduleNext()
    {
        using namespace ns3;
        Time wait = Seconds(m_interval->GetValue(m_meanInterval.GetSeconds(), 0));
        m_next = Simulator::Schedule(wait, &PoissonSource::Send, this);
    }

    void Send()
    {
        m_socket->Send(ns3::Create<ns3::Packet>(PACKET_SIZE));
        (*m_sent)++;
        ScheduleNext();
    }

    ns3::Address m_to;                                   ///< destination
    ns3::Time m_meanInterval;                            ///< mean time between two packets
    uint64_t* m_sent;                                    ///< counts the packets
    ns3::Ptr<ns3::ExponentialRandomVariable> m_interval; ///< time between two packets
    ns3::Ptr<ns3::Socket> m_socket;                      ///< UDP socket
    ns3::EventId m_next;                                 ///< the next packet
};

} // namespace p4sim_example

#endif // P4SIM_PIFO_EXAMPLE_H
