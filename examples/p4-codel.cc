/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * CoDel in the egress of a P4 switch: active queue management the way a
 * programmable switch such as Tofino does it (P4-CoDel, Kundel et al., 2018).
 *
 *   host0 (10.1.1.1) ──1 Gbps──┐
 *                               ├── P4 switch ──100 Mbps──> host2 (10.1.1.3)
 *   host1 (10.1.1.2) ──1 Gbps──┘
 *
 * host0 and host1 each send one TCP flow to host2 for 10 s; every link has 5 ms
 * of propagation delay (20 ms round trip). The port to host2 is the bottleneck,
 * and its queue holds 1000 packets (QueueBufferSize), 120 ms at 100 Mbps.
 * Without AQM (--aqm=none) TCP fills this queue: every packet waits tens of
 * milliseconds, and the round trip grows by that much (bufferbloat). With
 * CoDel (codel.p4, the default) the egress drops packets once the time in the
 * queue has stayed above 5 ms for 100 ms, and TCP keeps the queue short while
 * the link stays busy. The P4 program measures the time each packet spends in
 * the queue (deq_timedelta) and counts CoDel's drops, in registers.
 */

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

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("P4CoDel");

namespace
{

/// Bytes that the sink had received at the start of the measurement
uint64_t g_rxAtStart = 0;

/// Fills the ARP caches of the hosts with each other's addresses: the P4
/// program forwards IPv4 only, so ARP requests would go nowhere
void
FillArpCaches(const Ipv4InterfaceContainer& interfaces)
{
    for (uint32_t i = 0; i < interfaces.GetN(); i++)
    {
        auto [ipv4, ifIndex] = interfaces.Get(i);
        Ptr<ArpCache> cache =
            DynamicCast<Ipv4L3Protocol>(ipv4)->GetInterface(ifIndex)->GetArpCache();
        for (uint32_t j = 0; j < interfaces.GetN(); j++)
        {
            if (i != j)
            {
                ArpCache::Entry* entry = cache->Add(interfaces.GetAddress(j));
                entry->SetMacAddress(
                    interfaces.Get(j).first->GetNetDevice(interfaces.Get(j).second)->GetAddress());
                entry->MarkPermanent();
            }
        }
    }
}

/// Entry \p index of register MyEgress.<name> of the switch
uint64_t
Register(Ptr<P4SwitchNetDevice> sw, const std::string& name, size_t index)
{
    bm::Data value;
    sw->GetCore()->register_read(0, "MyEgress." + name, index, &value);
    return value.get<uint64_t>();
}

} // namespace

int
main(int argc, char* argv[])
{
    std::string aqm = "codel";
    double seconds = 10.0;
    CommandLine cmd;
    cmd.AddValue("aqm", "Queue management of the switch: codel or none (drop-tail)", aqm);
    cmd.AddValue("seconds", "How long the TCP flows send", seconds);
    cmd.Parse(argc, argv);
    if (aqm != "codel" && aqm != "none")
    {
        std::cerr << "--aqm must be codel or none" << std::endl;
        return 1;
    }

    // Full-size segments, and buffers large enough that TCP can fill the queue
    Config::SetDefault("ns3::TcpSocket::SegmentSize", UintegerValue(1448));
    Config::SetDefault("ns3::TcpSocket::SndBufSize", UintegerValue(4 << 20));
    Config::SetDefault("ns3::TcpSocket::RcvBufSize", UintegerValue(4 << 20));

    std::string p4Dir = GetP4ExamplePath() + "/codel";
    NodeContainer hosts;
    hosts.Create(3);
    Ptr<Node> switchNode = CreateObject<Node>();

    P4Helper p4;
    p4.SetDeviceAttribute("JsonPath", StringValue(p4Dir + "/codel.json"));
    p4.SetDeviceAttribute("FlowTablePath", StringValue(p4Dir + "/flowtable_0.txt"));
    p4.SetDeviceAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_V1MODEL));
    p4.SetDeviceAttribute("QueueBufferSize", UintegerValue(1000));
    Ptr<P4SwitchNetDevice> sw = DynamicCast<P4SwitchNetDevice>(p4.Install(switchNode).Get(0));

    SwitchedEthernetHelper eth;
    eth.SetChannelAttribute("DataRate", StringValue("1Gbps"));
    eth.SetChannelAttribute("Delay", StringValue("5ms"));
    NetDeviceContainer devices = eth.Install(sw, hosts);
    // The link to host 2 is the bottleneck
    sw->GetPortChannel(2)->SetAttribute("DataRate", DataRateValue(DataRate("100Mbps")));

    InternetStackHelper internet;
    internet.Install(hosts);
    Ipv4AddressHelper ipv4;
    ipv4.SetBase("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer interfaces = ipv4.Assign(devices);
    FillArpCaches(interfaces);

    // The switch loads its flow table now, which turns CoDel on
    sw->Initialize();
    if (aqm == "none")
    {
        bm::Data off(0);
        sw->GetCore()->register_write(0, "MyEgress.codel_on", 0, off);
    }

    const uint16_t port = 5000;
    PacketSinkHelper sink("ns3::TcpSocketFactory", InetSocketAddress(Ipv4Address::GetAny(), port));
    ApplicationContainer sinkApp = sink.Install(hosts.Get(2));
    for (uint32_t f = 0; f < 2; f++)
    {
        BulkSendHelper source("ns3::TcpSocketFactory",
                              InetSocketAddress(interfaces.GetAddress(2), port));
        ApplicationContainer app = source.Install(hosts.Get(f));
        app.Start(Seconds(0.1 + 0.5 * f));
        app.Stop(Seconds(0.1 + seconds));
    }

    // Goodput from 1 s, after the start of both flows, until they stop sending;
    // what they have buffered then still arrives later, and is not counted
    Ptr<PacketSink> sinkOf2 = DynamicCast<PacketSink>(sinkApp.Get(0));
    const Time measureFrom = Seconds(1);
    const Time measureTo = Seconds(0.1 + seconds);
    uint64_t rxAtEnd = 0;
    Simulator::Schedule(measureFrom, [sinkOf2]() { g_rxAtStart = sinkOf2->GetTotalRx(); });
    Simulator::Schedule(measureTo, [sinkOf2, &rxAtEnd]() { rxAtEnd = sinkOf2->GetTotalRx(); });

    Simulator::Stop(Seconds(seconds + 1));
    Simulator::Run();

    double goodput = (rxAtEnd - g_rxAtStart) * 8.0 / (measureTo - measureFrom).GetSeconds() / 1e6;
    uint64_t packets = Register(sw, "packets", 2);
    double meanQueue = packets ? Register(sw, "queue_time", 2) / 1e6 / packets : 0;
    double maxQueue = Register(sw, "max_queue_time", 2) / 1e6;
    uint64_t drops = Register(sw, "drops", 2);

    std::cout << "Queue management of the port to host 2: "
              << (aqm == "codel" ? "CoDel (target 5 ms, interval 100 ms)" : "none (drop-tail)")
              << "\n\n"
              << std::fixed << std::setprecision(1) << "TCP goodput to host 2:  " << goodput
              << " Mbps (at most 95.6)\n"
              << "time in the queue:      mean " << meanQueue << " ms, max " << maxQueue << " ms ("
              << packets << " packets)\n"
              << "dropped by CoDel:       " << drops << " packets\n";

    Simulator::Destroy();
    // 1448 bytes of payload in a frame of 1514: at most 95.6 Mbps
    int failed = p4sim_example::Check(goodput > 85, "the TCP flows keep the 100 Mbps link busy");
    if (aqm == "codel")
    {
        failed |= p4sim_example::Check(meanQueue < 10,
                                       "CoDel keeps the mean time in the queue below 10 ms");
        failed |= p4sim_example::Check(drops > 0, "CoDel dropped packets");
    }
    else
    {
        failed |= p4sim_example::Check(meanQueue > 30,
                                       "without AQM, TCP fills the queue (mean above 30 ms)");
        failed |= p4sim_example::Check(drops == 0, "without AQM, CoDel drops nothing");
    }
    return failed;
}
