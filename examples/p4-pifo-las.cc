/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * Least attained service (LAS) with a PIFO, and on switches without PIFOs:
 * SP-PIFO and AIFO.
 *
 *   host0 (long flow)   ──1 Gbps──┐
 *   host1 (long flow)   ──1 Gbps──┤
 *   host2 (short flows) ──1 Gbps──┼── P4 switch ──100 Mbps──> host4 (10.1.1.5)
 *   host3 (short flows) ──1 Gbps──┘
 *
 * host0 and host1 each send a long TCP flow to host4, which keeps the queue of
 * the bottleneck full. From 0.5 s on, host2 and host3 start short TCP flows of
 * 10 to 100 KB to host4, at random times (Poisson arrivals). The P4 program
 * (las.p4) gives each packet the rank LAS asks for: the bytes that its flow sent
 * before it. Short flows thus pass the long ones, without the switch knowing how
 * long a flow is.
 *
 * The example builds this network four times, side by side in one simulation,
 * with the same flows, and serves the ranks in four ways:
 *   FIFO     the priority queues, all packets in queue 0: the ranks do nothing
 *   SP-PIFO  the ranks go to the 8 priority queues by SP-PIFO (sp_pifo.p4)
 *   AIFO     one FIFO; the ranks decide which packets enter it (aifo.p4)
 *   PIFO     ns3::P4PifoScheduler: the smallest rank leaves first
 * It prints the flow completion time (FCT) of the short flows, from the start of
 * the sender (the TCP handshake included) until the last byte reached host4, and
 * the goodput of the long flows while short flows arrive.
 *
 * What to expect: behind the full FIFO, a short flow waits about 15 ms per round
 * trip. SP-PIFO's priority queues come close to the PIFO. AIFO keeps the queue
 * short for the short flows, but it reorders nothing: it drops. LAS ranks only
 * grow, so a long flow's own earlier packets have the smaller ranks, and AIFO
 * drops the long flow, its retransmissions too, whenever the queue holds more
 * than an eighth of its capacity. Each lost retransmission costs TCP a timeout
 * (200 ms): the long flows lose much of their goodput, and a short flow that
 * loses one takes over 200 ms.
 */

#include "pifo-example.h"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <vector>

using namespace ns3;
using namespace p4sim_example;

NS_LOG_COMPONENT_DEFINE("P4PifoLas");

namespace
{

const uint32_t BOTTLENECK = 4; ///< the port of the switch to host4

/// A short flow
struct ShortFlow
{
    Time start;           ///< when its sender starts
    uint32_t sender;      ///< host2 or host3
    uint32_t bytes;       ///< its length
    uint64_t received{0}; ///< bytes that reached host4
    Time done;            ///< when the last byte reached host4 (zero until then)
};

void
ShortFlowRx(ShortFlow* flow, Ptr<const Packet> packet, const Address&)
{
    flow->received += packet->GetSize();
    if (flow->received >= flow->bytes && flow->done.IsZero())
    {
        flow->done = Simulator::Now();
    }
}

/// What a network measured
struct LasResult
{
    std::vector<ShortFlow> flows;  ///< its short flows
    Ptr<PacketSink> longSinks[2];  ///< the receivers of the long flows
    uint64_t longAtStart[2]{0, 0}; ///< their bytes when the short flows begin
    double longMbps{0};            ///< goodput of the long flows while short flows arrive
};

/// The FCTs of the short flows that finished, in ms, sorted
std::vector<double>
CompletionTimes(const std::vector<ShortFlow>& flows)
{
    std::vector<double> fcts;
    for (const ShortFlow& f : flows)
    {
        if (!f.done.IsZero())
        {
            fcts.push_back((f.done - f.start).GetSeconds() * 1000);
        }
    }
    std::sort(fcts.begin(), fcts.end());
    return fcts;
}

} // namespace

int
main(int argc, char* argv[])
{
    // Linux's minimum retransmission timeout, and its first one for a SYN. Large
    // buffers, as in p4-codel: with the default 128 KB, ns-3's TCP that lost many
    // packets of one window has no new data to send, and repairs one loss per timeout
    Config::SetDefault("ns3::TcpSocket::SegmentSize", UintegerValue(1448));
    Config::SetDefault("ns3::TcpSocket::SndBufSize", UintegerValue(4 << 20));
    Config::SetDefault("ns3::TcpSocket::RcvBufSize", UintegerValue(4 << 20));
    Config::SetDefault("ns3::TcpSocketBase::MinRto", TimeValue(MilliSeconds(200)));
    Config::SetDefault("ns3::TcpSocket::ConnTimeout", TimeValue(Seconds(1)));

    double seconds = 2.0;
    double arrivals = 25;
    CommandLine cmd;
    cmd.AddValue("seconds", "How long short flows arrive", seconds);
    cmd.AddValue("arrivals", "Short flows per second, from host2 and host3 together", arrivals);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(seconds <= 0 || arrivals <= 0, "--seconds and --arrivals must be above 0");

    // The short flows: the same for every network
    const Time firstShort = Seconds(0.5); // the long flows have filled the queue
    const Time lastShort = firstShort + Seconds(seconds);
    std::vector<ShortFlow> shortFlows;
    Ptr<ExponentialRandomVariable> gap = CreateObject<ExponentialRandomVariable>();
    gap->SetStream(1);
    Ptr<UniformRandomVariable> pick = CreateObject<UniformRandomVariable>();
    pick->SetStream(2);
    for (Time t = firstShort + Seconds(gap->GetValue(1 / arrivals, 0)); t < lastShort;
         t += Seconds(gap->GetValue(1 / arrivals, 0)))
    {
        uint32_t sender = 2 + pick->GetInteger(0, 1);
        uint32_t bytes = pick->GetInteger(10, 100) * 1000;
        shortFlows.push_back({t, sender, bytes});
    }

    std::vector<PifoNetwork> nets;
    std::vector<LasResult> results(std::size(RANK_SCHEDULERS));
    for (size_t n = 0; n < std::size(RANK_SCHEDULERS); n++)
    {
        nets.push_back(BuildPifoNetwork("las", 5, RANK_SCHEDULERS[n], MicroSeconds(10)));
        const PifoNetwork& net = nets.back();
        LasResult& result = results[n];
        Ipv4Address to = net.interfaces.GetAddress(4);

        for (uint32_t f = 0; f < 2; f++)
        {
            uint16_t port = 5000 + f;
            PacketSinkHelper sink("ns3::TcpSocketFactory",
                                  InetSocketAddress(Ipv4Address::GetAny(), port));
            result.longSinks[f] = DynamicCast<PacketSink>(sink.Install(net.hosts.Get(4)).Get(0));
            BulkSendHelper source("ns3::TcpSocketFactory", InetSocketAddress(to, port));
            ApplicationContainer app = source.Install(net.hosts.Get(f));
            app.Start(Seconds(0.05));
            app.Stop(lastShort);
        }

        result.flows = shortFlows;
        for (size_t i = 0; i < result.flows.size(); i++)
        {
            ShortFlow& flow = result.flows[i];
            uint16_t port = 6000 + i;
            PacketSinkHelper sink("ns3::TcpSocketFactory",
                                  InetSocketAddress(Ipv4Address::GetAny(), port));
            ApplicationContainer sinkApp = sink.Install(net.hosts.Get(4));
            sinkApp.Get(0)->TraceConnectWithoutContext("Rx",
                                                       MakeBoundCallback(&ShortFlowRx, &flow));
            BulkSendHelper source("ns3::TcpSocketFactory", InetSocketAddress(to, port));
            source.SetAttribute("MaxBytes", UintegerValue(flow.bytes));
            ApplicationContainer app = source.Install(net.hosts.Get(flow.sender));
            app.Start(flow.start);
        }

        // The goodput of the long flows while short flows arrive
        Simulator::Schedule(firstShort, [&result]() {
            for (uint32_t f = 0; f < 2; f++)
            {
                result.longAtStart[f] = result.longSinks[f]->GetTotalRx();
            }
        });
        Simulator::Schedule(lastShort, [&result, seconds]() {
            uint64_t bytes = 0;
            for (uint32_t f = 0; f < 2; f++)
            {
                bytes += result.longSinks[f]->GetTotalRx() - result.longAtStart[f];
            }
            result.longMbps = bytes * 8.0 / seconds / 1e6;
        });
    }
    // The last short flows have a second to finish
    Simulator::Stop(lastShort + Seconds(1));
    Simulator::Run();

    std::cout << "LAS: 2 long TCP flows and " << shortFlows.size()
              << " short ones (10-100 KB) into 100 Mbps, four switches side by side\n\n"
              << "scheduler   short flows done   FCT (ms): mean   median      max"
              << "   long flows (Mbps)   dropped: queue   AIFO\n";
    std::vector<double> meanFct(nets.size());
    bool allDone = true;
    for (size_t n = 0; n < nets.size(); n++)
    {
        std::vector<double> fcts = CompletionTimes(results[n].flows);
        allDone &= fcts.size() == shortFlows.size();
        double sum = 0;
        for (double f : fcts)
        {
            sum += f;
        }
        meanFct[n] = fcts.empty() ? 0 : sum / fcts.size();
        std::cout << std::left << std::setw(12) << nets[n].scheduler.name << std::right
                  << std::setw(8) << fcts.size() << " of " << std::setw(3) << shortFlows.size()
                  << std::fixed << std::setprecision(1) << std::setw(17) << meanFct[n]
                  << std::setw(9) << (fcts.empty() ? 0 : fcts[fcts.size() / 2]) << std::setw(9)
                  << (fcts.empty() ? 0 : fcts.back()) << std::setw(20) << results[n].longMbps
                  << std::setw(17) << QueueDrops(nets[n]) << std::setw(7)
                  << AifoDrops(nets[n], BOTTLENECK) << "\n";
    }
    std::cout << "\nSP-PIFO pushed its bounds down "
              << ReadP4Register(nets[1].sw, "sp_pifo_push_downs", BOTTLENECK)
              << " times (a packet with a rank below all bounds)\n";
    Simulator::Destroy();

    // FIFO 0, SP-PIFO 1, AIFO 2, PIFO 3
    return Check(allDone && meanFct[3] * 4 < meanFct[0] && meanFct[1] < meanFct[3] * 2 &&
                     meanFct[2] < meanFct[0],
                 "all short flows finished; their mean FCT with the PIFO is below a quarter "
                 "of the FIFO's, with SP-PIFO below twice the PIFO's, with AIFO below the FIFO's");
}
