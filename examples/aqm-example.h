/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * \file
 * The network and the measurements of p4-codel and p4-red:
 *
 *   host0 (10.1.1.1) ──1 Gbps──┐
 *                               ├── P4 switch ──100 Mbps──> host2 (10.1.1.3)
 *   host1 (10.1.1.2) ──1 Gbps──┘
 *
 * Every link has 5 ms of propagation delay (20 ms round trip). The output
 * queues of the switch hold 1000 packets (QueueBufferSize), 121 ms at 100 Mbps.
 * host0 and host1 each send one TCP flow to host2, from 0.1 s and 0.6 s on, with
 * full-size segments and buffers large enough to fill the queue. Both
 * measurements cover the same window, from 1 s, after both flows have started,
 * until they stop sending: the goodput at host2, and the statistics that the P4
 * program keeps in registers for the port to host2.
 */

#ifndef P4SIM_AQM_EXAMPLE_H
#define P4SIM_AQM_EXAMPLE_H

#include "example-check.h"

#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/format-utils.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"
#include "ns3/p4-helper.h"
#include "ns3/p4-switch-core.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/switched-ethernet-helper.h"

#include <iomanip>
#include <iostream>
#include <memory>
#include <string>

namespace p4sim_example
{

/// The port of the switch to host2, the bottleneck
const uint32_t AQM_PORT = 2;

/// What a run measured. The goodput and the time in the queue cover the window
/// (the flows in steady state); the drops and marks cover the whole run, as an AQM
/// acts mostly when the flows start, and rarely afterwards.
struct AqmResult
{
    double goodputMbps{0};  ///< TCP goodput at host2, in the window
    uint64_t packets{0};    ///< packets that left the queue of the bottleneck, in the window
    double meanQueueMs{0};  ///< their mean time in the queue
    double maxQueueMs{0};   ///< the longest
    uint64_t runPackets{0}; ///< packets that left the queue, in the whole run
    uint64_t drops{0};      ///< packets that the AQM dropped, in the whole run
    uint64_t marks{0};      ///< packets that the AQM marked ECN 3, in the whole run
};

/// The measurement window: from 1 s, after both flows have started, until they
/// stop sending; what they have buffered then still arrives later, and is not
/// counted. After losses the goodput in the window can exceed the link a little:
/// data that arrived before the window, held back behind a lost packet, reaches
/// the application in it.
struct AqmWindow
{
    ns3::Time from; ///< start
    ns3::Time to;   ///< end
};

/// The window of a run whose flows send for \p seconds (more than 1)
inline AqmWindow
MeasurementWindow(double seconds)
{
    return {ns3::Seconds(1), ns3::Seconds(0.1 + seconds)};
}

/// Full-size segments, and large buffers: TCP can fill the queue, and ns-3's TCP
/// recovers from losses at full speed only with them
inline void
ConfigureAqmTcp()
{
    using namespace ns3;
    Config::SetDefault("ns3::TcpSocket::SegmentSize", UintegerValue(1448));
    Config::SetDefault("ns3::TcpSocket::SndBufSize", UintegerValue(4 << 20));
    Config::SetDefault("ns3::TcpSocket::RcvBufSize", UintegerValue(4 << 20));
}

/// The hosts and the switch
struct AqmNetwork
{
    ns3::NodeContainer hosts;               ///< host0, host1, host2
    ns3::Ipv4InterfaceContainer interfaces; ///< their addresses
    ns3::Ptr<ns3::P4SwitchNetDevice> sw;    ///< the switch
};

/// Build the network with the P4 program examples/p4src/<\p name>/<\p name>.json and
/// its flowtable_0.txt; the switch loads them now
inline AqmNetwork
BuildAqmNetwork(const std::string& name)
{
    using namespace ns3;
    AqmNetwork net;
    std::string dir = GetP4ExamplePath() + "/" + name;
    net.hosts.Create(3);
    Ptr<Node> switchNode = CreateObject<Node>();

    P4Helper p4;
    p4.SetDeviceAttribute("JsonPath", StringValue(dir + "/" + name + ".json"));
    p4.SetDeviceAttribute("FlowTablePath", StringValue(dir + "/flowtable_0.txt"));
    p4.SetDeviceAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_V1MODEL));
    p4.SetDeviceAttribute("QueueBufferSize", UintegerValue(1000));
    net.sw = DynamicCast<P4SwitchNetDevice>(p4.Install(switchNode).Get(0));

    SwitchedEthernetHelper eth;
    eth.SetChannelAttribute("DataRate", StringValue("1Gbps"));
    eth.SetChannelAttribute("Delay", StringValue("5ms"));
    NetDeviceContainer devices = eth.Install(net.sw, net.hosts);
    net.sw->GetPortChannel(AQM_PORT)->SetAttribute("DataRate", DataRateValue(DataRate("100Mbps")));

    InternetStackHelper internet;
    internet.Install(net.hosts);
    Ipv4AddressHelper ipv4;
    ipv4.SetBase("10.1.1.0", "255.255.255.0");
    net.interfaces = ipv4.Assign(devices);

    // The P4 program forwards IPv4 only, so ARP requests would go nowhere: fill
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
    return net;
}

/// Entry \p index of register MyEgress.<\p name>; a register that the program does
/// not have ends the run, so that a renamed register cannot pass as zero
inline uint64_t
ReadRegister(ns3::Ptr<ns3::P4SwitchNetDevice> sw, const std::string& name, size_t index)
{
    bm::Data value;
    auto rc = sw->GetCore()->register_read(0, "MyEgress." + name, index, &value);
    NS_ABORT_MSG_IF(rc != bm::Register::RegisterErrorCode::SUCCESS,
                    "cannot read register MyEgress." << name << "[" << index << "]");
    return value.get<uint64_t>();
}

/// Write \p value into entry \p index of register MyEgress.<\p name>
inline void
WriteRegister(ns3::Ptr<ns3::P4SwitchNetDevice> sw,
              const std::string& name,
              size_t index,
              uint64_t value)
{
    auto rc = sw->GetCore()->register_write(0, "MyEgress." + name, index, bm::Data(value));
    NS_ABORT_MSG_IF(rc != bm::Register::RegisterErrorCode::SUCCESS,
                    "cannot write register MyEgress." << name << "[" << index << "]");
}

/// Host0 and host1 each send one TCP flow to \p to on \p receiver, for \p seconds
/// from 0.1 s and 0.6 s on; the goodput at the receiver over \p window goes to \p result
inline void
StartAqmFlows(const ns3::NodeContainer& senders,
              ns3::Ptr<ns3::Node> receiver,
              ns3::Ipv4Address to,
              double seconds,
              AqmWindow window,
              AqmResult* result)
{
    using namespace ns3;
    const uint16_t port = 5000;
    PacketSinkHelper sinkHelper("ns3::TcpSocketFactory",
                                InetSocketAddress(Ipv4Address::GetAny(), port));
    Ptr<PacketSink> sink = DynamicCast<PacketSink>(sinkHelper.Install(receiver).Get(0));
    for (uint32_t f = 0; f < 2; f++)
    {
        BulkSendHelper source("ns3::TcpSocketFactory", InetSocketAddress(to, port));
        ApplicationContainer app = source.Install(senders.Get(f));
        app.Start(Seconds(0.1 + 0.5 * f));
        app.Stop(Seconds(0.1 + seconds));
    }
    auto atStart = std::make_shared<uint64_t>(0);
    Simulator::Schedule(window.from, [sink, atStart]() { *atStart = sink->GetTotalRx(); });
    Simulator::Schedule(window.to, [sink, atStart, window, result]() {
        result->goodputMbps =
            (sink->GetTotalRx() - *atStart) * 8.0 / (window.to - window.from).GetSeconds() / 1e6;
    });
}

/// The time in the queue of the port to host2 over \p window, from the registers
/// packets, queue_time and max_queue_time of the P4 program
inline void
MeasureP4Queue(ns3::Ptr<ns3::P4SwitchNetDevice> sw, AqmWindow window, AqmResult* result)
{
    using namespace ns3;
    auto atStart = std::make_shared<std::pair<uint64_t, uint64_t>>(); // packets, queue_time
    Simulator::Schedule(window.from, [sw, atStart]() {
        *atStart = {ReadRegister(sw, "packets", AQM_PORT),
                    ReadRegister(sw, "queue_time", AQM_PORT)};
        WriteRegister(sw, "max_queue_time", AQM_PORT, 0); // the longest from now on
    });
    Simulator::Schedule(window.to, [sw, atStart, result]() {
        result->packets = ReadRegister(sw, "packets", AQM_PORT) - atStart->first;
        uint64_t queueTime = ReadRegister(sw, "queue_time", AQM_PORT) - atStart->second;
        result->meanQueueMs = result->packets ? queueTime / 1e6 / result->packets : 0;
        result->maxQueueMs = ReadRegister(sw, "max_queue_time", AQM_PORT) / 1e6;
    });
}

/// After the run: the packets of the whole run and the AQM's drops and, with
/// \p marks, its marks, from the registers packets, drops and marks
inline void
ReadP4Totals(ns3::Ptr<ns3::P4SwitchNetDevice> sw, bool marks, AqmResult* result)
{
    result->runPackets = ReadRegister(sw, "packets", AQM_PORT);
    result->drops = ReadRegister(sw, "drops", AQM_PORT);
    result->marks = marks ? ReadRegister(sw, "marks", AQM_PORT) : 0;
}

/// Print what the run measured. At most \p maxGoodput Mbps fit on the link: 1448
/// bytes of payload in a frame of 1514 bytes on Ethernet, 95.6 Mbps
inline void
PrintAqmResult(const AqmResult& r, AqmWindow window, bool marks, double maxGoodput = 95.6)
{
    std::cout << std::fixed << std::setprecision(1) << "From " << window.from.GetSeconds()
              << " s to " << window.to.GetSeconds() << " s, both flows sending:\n"
              << "  TCP goodput to host 2:  " << r.goodputMbps << " Mbps (at most " << maxGoodput
              << ")\n"
              << "  time in the queue:      mean " << r.meanQueueMs << " ms, max " << r.maxQueueMs
              << " ms (" << r.packets << " packets)\n"
              << "In the whole run (" << r.runPackets << " packets through the queue):\n";
    if (marks)
    {
        std::cout << "  marked ECN 3:           " << r.marks << " packets\n";
    }
    std::cout << "  dropped by the AQM:     " << r.drops << " packets\n";
}

} // namespace p4sim_example

#endif // P4SIM_AQM_EXAMPLE_H
