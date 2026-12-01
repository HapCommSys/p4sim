/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * Weighted fair queueing with a PIFO: the P4 program computes a rank for each
 * packet, and the switch sends the packet with the smallest rank first
 * (QueueScheduler ns3::P4PifoScheduler).
 *
 *   host0 (10.1.1.1, weight 1) ──1 Gbps──┐
 *   host1 (10.1.1.2, weight 1) ──1 Gbps──┼── P4 switch ──100 Mbps──> host3 (10.1.1.4)
 *   host2 (10.1.1.3, weight 2) ──1 Gbps──┘
 *
 * Each of hosts 0 to 2 sends a UDP flow of 60 Mbps to host 3 with random times
 * between the packets (Poisson arrivals): 180 Mbps into a port of 100 Mbps.
 * The P4 program (stfq.p4) implements start-time fair queueing (STFQ): the rank
 * of a packet is its start time in virtual time, and a flow of twice the weight
 * advances its start times half as fast per byte. The weights 1:1:2 are in the
 * flow table (as costs per byte, 2:2:1), so the flows get 25 %, 25 % and 50 % of
 * the port. The program drops the packets of a flow that runs too far ahead of
 * the virtual time (the flow's buffer).
 *
 * With --scheduler=strict the switch serves its usual priority queues, all
 * packets in queue 0, and the example empties the weight table, so the program
 * computes no ranks: the port's FIFO shares the link by the arrival rates, about
 * a third each.
 */

#include "pifo-example.h"

#include <cmath>
#include <iomanip>

using namespace ns3;
using namespace p4sim_example;

NS_LOG_COMPONENT_DEFINE("P4PifoStfq");

namespace
{

/// A flow and what reached the receiver
struct Flow
{
    uint32_t weight;      ///< its weight in the flow table
    uint64_t sent{0};     ///< packets sent
    uint64_t rxBytes{0};  ///< bytes received in the measurement window
    uint32_t received{0}; ///< packets received, in all
};

/// The measurement window: after the start, until the senders stop
Time g_measureFrom;
Time g_measureTo;

void
Received(Flow* flow, Ptr<const Packet> packet, const Address&)
{
    flow->received++;
    if (Simulator::Now() >= g_measureFrom && Simulator::Now() <= g_measureTo)
    {
        flow->rxBytes += packet->GetSize();
    }
}

} // namespace

int
main(int argc, char* argv[])
{
    std::string scheduler = "pifo";
    std::string rate = "60Mbps";
    double seconds = 2.0;
    CommandLine cmd;
    cmd.AddValue("scheduler",
                 "pifo: STFQ ranks in one PIFO per port; strict: priority queues, one FIFO",
                 scheduler);
    cmd.AddValue("rate", "Data rate of each flow", rate);
    cmd.AddValue("seconds", "How long the flows send", seconds);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(scheduler != "pifo" && scheduler != "strict",
                    "--scheduler must be pifo or strict");
    bool pifo = scheduler == "pifo";

    // The switch loads its flow table now; without PIFOs, the ranks mean nothing
    PifoNetwork net = BuildPifoNetwork(
        "stfq",
        4,
        {scheduler.c_str(), pifo ? "ns3::P4PifoScheduler" : "ns3::P4StrictPriorityScheduler", 0},
        MicroSeconds(1));
    Ptr<P4SwitchNetDevice> sw = net.sw;
    if (!pifo)
    {
        sw->GetCore()->mt_clear_entries(0, "MyIngress.flow_weight", false);
    }

    const Time start = Seconds(0.1);
    g_measureFrom = start + Seconds(0.2); // after the queue has filled
    g_measureTo = start + Seconds(seconds);
    Flow flows[3] = {{1}, {1}, {2}};
    for (uint32_t f = 0; f < 3; f++)
    {
        uint16_t port = 5000 + f;
        PacketSinkHelper sink("ns3::UdpSocketFactory",
                              InetSocketAddress(Ipv4Address::GetAny(), port));
        ApplicationContainer sinkApp = sink.Install(net.hosts.Get(3));
        sinkApp.Get(0)->TraceConnectWithoutContext("Rx", MakeBoundCallback(&Received, &flows[f]));

        Ptr<PoissonSource> source =
            CreateObject<PoissonSource>(InetSocketAddress(net.interfaces.GetAddress(3), port),
                                        DataRate(rate),
                                        f,
                                        &flows[f].sent);
        net.hosts.Get(f)->AddApplication(source);
        source->SetStartTime(start);
        source->SetStopTime(start + Seconds(seconds));
    }

    Simulator::Stop(start + Seconds(seconds + 1));
    Simulator::Run();

    uint64_t total = 0;
    uint32_t weights = 0;
    for (const Flow& f : flows)
    {
        total += f.rxBytes;
        weights += f.weight;
    }
    double window = (g_measureTo - g_measureFrom).GetSeconds();
    std::cout << (pifo ? "STFQ ranks in a PIFO per port"
                       : "Strict priority, all packets in queue 0")
              << ": three flows of " << rate << " into 100 Mbps\n\n"
              << "flow  weight     sent  received   goodput (Mbps)   share   expected"
              << (pifo ? "   dropped ahead" : "") << "\n";
    int failed = 0;
    for (uint32_t f = 0; f < 3; f++)
    {
        const Flow& flow = flows[f];
        double share = total ? double(flow.rxBytes) / total : 0;
        double expected = pifo ? double(flow.weight) / weights : 1.0 / 3;
        std::cout << std::setw(4) << f << std::setw(8) << flow.weight << std::setw(9) << flow.sent
                  << std::setw(10) << flow.received << std::fixed << std::setprecision(1)
                  << std::setw(17) << flow.rxBytes * 8 / window / 1e6 << std::setw(7) << share * 100
                  << " %" << std::setw(8) << expected * 100 << " %";
        if (pifo)
        {
            std::cout << std::setw(18) << ReadP4Register(sw, "ahead_drops", f);
            failed |= std::abs(share - expected) > 0.05 * expected;
        }
        std::cout << "\n";
    }
    if (pifo)
    {
        std::cout << "\nThe PIFO dropped " << QueueDrops(net)
                  << " packets; virtual time at the end: " << ReadP4Register(sw, "virtual_time", 0)
                  << "\n";
    }
    Simulator::Destroy();
    if (!pifo)
    {
        return 0; // a FIFO: the shares follow the arrival rates
    }
    return Check(!failed, "the flows got the shares of their weights, within 5 %");
}
