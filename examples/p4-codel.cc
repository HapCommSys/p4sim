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
 * The network is in aqm-example.h: two TCP flows through a 100 Mbps port whose
 * queue holds 1000 packets (121 ms), with a round trip of 20 ms.
 *
 * Without AQM (--aqm=none) TCP fills this queue: every packet waits tens of
 * milliseconds, and the round trip grows by that much (bufferbloat). With
 * CoDel (codel.p4, the default) the egress drops packets once the time in the
 * queue has stayed above 5 ms for 100 ms, and TCP keeps the queue short while
 * the link stays busy, with a few drops. The P4 program measures the time each
 * packet spends in the queue (deq_timedelta) and counts CoDel's drops, in
 * registers.
 *
 * --model=ns3 runs the same network without P4, as a baseline: an ns-3 router
 * with ns-3's CoDelQueueDisc (or, with --aqm=none, a FIFO of 1000 packets) on
 * its 100 Mbps link. Its links are point-to-point links, whose 2 bytes of PPP
 * header instead of 14 of Ethernet leave a little more goodput.
 */

#include "aqm-example.h"

#include "ns3/point-to-point-module.h"
#include "ns3/traffic-control-module.h"

using namespace ns3;
using namespace p4sim_example;

NS_LOG_COMPONENT_DEFINE("P4CoDel");

namespace
{

/// The packets that leave the queue disc, and the times in it of those that leave
/// it in a window
struct SojournCount
{
    AqmWindow window;  ///< the window
    AqmResult* result; ///< gets the packets and the longest time
    double totalMs{0}; ///< their total time
};

/// A packet left the queue disc after \p sojourn
void
CountSojourn(std::shared_ptr<SojournCount> count, Time sojourn)
{
    count->result->runPackets++;
    Time now = Simulator::Now();
    if (now >= count->window.from && now < count->window.to)
    {
        double ms = sojourn.GetSeconds() * 1e3;
        count->result->packets++;
        count->totalMs += ms;
        count->result->maxQueueMs = std::max(count->result->maxQueueMs, ms);
    }
}

/// The baseline: an ns-3 router with CoDelQueueDisc or a FIFO on its 100 Mbps link
void
RunNs3Router(bool codel, double seconds, AqmWindow window, AqmResult* result)
{
    NodeContainer hosts;
    hosts.Create(3);
    Ptr<Node> router = CreateObject<Node>();
    PointToPointHelper access;
    access.SetDeviceAttribute("DataRate", StringValue("1Gbps"));
    access.SetChannelAttribute("Delay", StringValue("5ms"));
    PointToPointHelper bottleneck;
    bottleneck.SetDeviceAttribute("DataRate", StringValue("100Mbps"));
    bottleneck.SetChannelAttribute("Delay", StringValue("5ms"));
    // The device holds one packet: the queue disc holds the backlog
    bottleneck.SetQueue("ns3::DropTailQueue<Packet>", "MaxSize", StringValue("1p"));
    NetDeviceContainer d0 = access.Install(hosts.Get(0), router);
    NetDeviceContainer d1 = access.Install(hosts.Get(1), router);
    NetDeviceContainer d2 = bottleneck.Install(router, hosts.Get(2));

    InternetStackHelper internet;
    internet.Install(hosts);
    internet.Install(router);
    TrafficControlHelper tch;
    tch.SetRootQueueDisc(codel ? "ns3::CoDelQueueDisc" : "ns3::FifoQueueDisc",
                         "MaxSize",
                         StringValue("1000p"));
    Ptr<QueueDisc> qdisc = tch.Install(d2.Get(0)).Get(0);
    Ipv4AddressHelper ipv4;
    ipv4.SetBase("10.1.1.0", "255.255.255.0");
    ipv4.Assign(d0);
    ipv4.SetBase("10.1.2.0", "255.255.255.0");
    ipv4.Assign(d1);
    ipv4.SetBase("10.1.3.0", "255.255.255.0");
    Ipv4InterfaceContainer i2 = ipv4.Assign(d2);
    Ipv4GlobalRoutingHelper::PopulateRoutingTables();

    StartAqmFlows(hosts, hosts.Get(2), i2.GetAddress(1), seconds, window, result);

    // The queue disc's own measurements, as those of the P4 program
    auto count = std::make_shared<SojournCount>(SojournCount{window, result});
    qdisc->TraceConnectWithoutContext("SojournTime", MakeBoundCallback(&CountSojourn, count));
    Simulator::Schedule(window.to, [count, result]() {
        result->meanQueueMs = result->packets ? count->totalMs / result->packets : 0;
    });

    Simulator::Stop(Seconds(seconds + 1));
    Simulator::Run();
    // CoDel drops at dequeue; the FIFO drops only at a full queue, before enqueue
    result->drops = qdisc->GetStats().nTotalDroppedPacketsAfterDequeue;
}

} // namespace

int
main(int argc, char* argv[])
{
    std::string aqm = "codel";
    std::string model = "p4";
    double seconds = 10.0;
    CommandLine cmd;
    cmd.AddValue("aqm", "Queue management of the bottleneck: codel or none (drop-tail)", aqm);
    cmd.AddValue("model", "p4 (the P4 switch) or ns3 (an ns-3 router, the baseline)", model);
    cmd.AddValue("seconds", "How long the TCP flows send, more than 1", seconds);
    cmd.Parse(argc, argv);
    if ((aqm != "codel" && aqm != "none") || (model != "p4" && model != "ns3") || seconds <= 1)
    {
        std::cerr << "--aqm must be codel or none, --model p4 or ns3, --seconds more than 1"
                  << std::endl;
        return 1;
    }
    const bool codel = aqm == "codel";

    ConfigureAqmTcp();
    AqmWindow window = MeasurementWindow(seconds);
    AqmResult r;
    if (model == "p4")
    {
        AqmNetwork net = BuildAqmNetwork("codel"); // its flow table turns CoDel on
        if (!codel)
        {
            WriteRegister(net.sw, "codel_on", 0, 0);
        }
        StartAqmFlows(net.hosts,
                      net.hosts.Get(2),
                      net.interfaces.GetAddress(2),
                      seconds,
                      window,
                      &r);
        MeasureP4Queue(net.sw, window, &r);
        Simulator::Stop(Seconds(seconds + 1));
        Simulator::Run();
        ReadP4Totals(net.sw, false, &r);
    }
    else
    {
        RunNs3Router(codel, seconds, window, &r);
    }

    std::cout << "Queue management of the 100 Mbps port: "
              << (codel ? "CoDel (target 5 ms, interval 100 ms)" : "none (drop-tail)") << ", in "
              << (model == "p4" ? "the egress of the P4 switch" : "an ns-3 router (baseline)")
              << "\n\n";
    // 1448 bytes of payload in a frame of 1514 (Ethernet) or 1502 (PPP)
    PrintAqmResult(r, window, false, model == "p4" ? 95.6 : 96.4);

    Simulator::Destroy();
    int failed = Check(r.goodputMbps > 85, "the TCP flows keep the 100 Mbps link busy");
    if (codel)
    {
        failed |= Check(r.meanQueueMs < 10, "CoDel keeps the mean time in the queue below 10 ms");
        // A broken control law (no control_law entries) drops about 1 % of the packets
        failed |= Check(r.drops > 0 && r.drops * 500 < r.runPackets,
                        "CoDel drops a few packets, fewer than 0.2 %");
    }
    else
    {
        failed |= Check(r.meanQueueMs > 30, "without AQM, TCP fills the queue (mean above 30 ms)");
        failed |= Check(r.drops == 0, "without AQM, nothing is dropped at dequeue");
    }
    return failed;
}
