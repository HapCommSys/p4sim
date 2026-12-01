/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * Hierarchical fair queueing with a PIFO tree (QueueScheduler
 * ns3::P4PifoTreeScheduler), next to the flat fair queueing of p4-pifo-stfq.
 *
 *   host0 (flow A1, class A) ──1 Gbps──┐
 *   host1 (flow A2, class A) ──1 Gbps──┼── P4 switch ──100 Mbps──> host3
 *   host2 (flow B1, class B) ──1 Gbps──┘
 *
 * Hosts 0 to 2 send a UDP flow each to host3, A1 at 120 Mbps, A2 at 60 Mbps and
 * B1 at 80 Mbps, with random times between the packets (Poisson arrivals). All
 * three send more than their share, and A1 and A2 at different rates, so that
 * class A splits evenly only if its node schedules its flows fairly (the
 * expected shares assume that each flow sends more than its share). After
 * --phase seconds flow A1 stops; A2 and B1 go on for another --phase seconds.
 * The example builds the network twice, side by side in one simulation, with
 * the same packets:
 *
 *   flat STFQ  one PIFO per port (ns3::P4PifoScheduler) and stfq.p4: the flows
 *              have the weights 1:1:2
 *   HPFQ       a PIFO tree per port, root(a(a1,a2),b) (ns3::P4PifoTreeScheduler),
 *              and hpfq.p4: the classes A and B share the port 1:1, the flows
 *              of class A share A's part 1:1
 *
 * While all three send, both give 25 %, 25 % and 50 %. Without A1, flat fair
 * queueing shares the port by the flows' weights, 1:2 for A2 and B1, so B1
 * takes most of what A1 leaves; the tree keeps A1's part in class A, so A2 and
 * B1 get 50 % each. That is what the hierarchy is for: the classes are isolated
 * from what happens within the others.
 */

#include "pifo-example.h"

#include <array>
#include <cmath>
#include <iomanip>
#include <iterator>
#include <vector>

using namespace ns3;
using namespace p4sim_example;

NS_LOG_COMPONENT_DEFINE("P4PifoHpfq");

namespace
{

const uint32_t FLOWS = 3;
const char* const FLOW_NAMES[FLOWS] = {"A1", "A2", "B1"};

/// A network: how it schedules, and its P4 program
struct Variant
{
    RankScheduler scheduler; ///< its name and QueueScheduler
    const char* program;     ///< in examples/p4src
    /// The expected shares of A1, A2 and B1: with all three, and without A1
    double expected[2][FLOWS];
};

const Variant VARIANTS[] = {
    {{"flat STFQ", "ns3::P4PifoScheduler", 0}, "stfq", {{0.25, 0.25, 0.5}, {0, 1.0 / 3, 2.0 / 3}}},
    {{"HPFQ",
      "ns3::P4PifoTreeScheduler[Tree=root(a(a1,a2),b)|DequeueRankFields=deq_rank0,deq_rank1]",
      0},
     "hpfq",
     {{0.25, 0.25, 0.5}, {0, 0.5, 0.5}}},
};

/// The two measurement windows: [from, to) of each phase
Time g_window[2][2];

/// Count the bytes of a packet that reached the receiver in the window it falls into
void
Received(uint64_t* bytes, Ptr<const Packet> packet, const Address&)
{
    Time now = Simulator::Now();
    for (int phase = 0; phase < 2; phase++)
    {
        if (now >= g_window[phase][0] && now < g_window[phase][1])
        {
            bytes[phase] += packet->GetSize();
        }
    }
}

} // namespace

int
main(int argc, char* argv[])
{
    std::string rates[FLOWS] = {"120Mbps", "60Mbps", "80Mbps"};
    double phase = 1.0;
    CommandLine cmd;
    cmd.AddValue("rateA1", "Data rate of flow A1", rates[0]);
    cmd.AddValue("rateA2", "Data rate of flow A2", rates[1]);
    cmd.AddValue("rateB1", "Data rate of flow B1", rates[2]);
    cmd.AddValue("phase", "Seconds with all three flows, then seconds without A1", phase);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(phase <= 0.3, "--phase must be above 0.3");

    const Time start = Seconds(0.1);
    const Time settle = Seconds(0.2); // after the start and after A1 stops
    for (int p = 0; p < 2; p++)
    {
        g_window[p][0] = start + Seconds(p * phase) + settle;
        g_window[p][1] = start + Seconds((p + 1) * phase);
    }

    std::vector<PifoNetwork> nets;
    // received[n][f][phase]: bytes; sent[n][f]: packets
    std::vector<std::vector<std::array<uint64_t, 2>>> received(
        std::size(VARIANTS),
        std::vector<std::array<uint64_t, 2>>(FLOWS));
    std::vector<std::vector<uint64_t>> sent(std::size(VARIANTS), std::vector<uint64_t>(FLOWS));
    for (size_t n = 0; n < std::size(VARIANTS); n++)
    {
        nets.push_back(
            BuildPifoNetwork(VARIANTS[n].program, 4, VARIANTS[n].scheduler, MicroSeconds(1)));
        PifoNetwork& net = nets.back();
        for (uint32_t f = 0; f < FLOWS; f++)
        {
            uint16_t port = 5000 + f;
            PacketSinkHelper sink("ns3::UdpSocketFactory",
                                  InetSocketAddress(Ipv4Address::GetAny(), port));
            ApplicationContainer sinkApp = sink.Install(net.hosts.Get(3));
            sinkApp.Get(0)->TraceConnectWithoutContext(
                "Rx",
                MakeBoundCallback(&Received, received[n][f].data()));
            // The same stream in both networks: the same packets at the same times
            Ptr<PoissonSource> source =
                CreateObject<PoissonSource>(InetSocketAddress(net.interfaces.GetAddress(3), port),
                                            DataRate(rates[f]),
                                            f,
                                            &sent[n][f]);
            net.hosts.Get(f)->AddApplication(source);
            source->SetStartTime(start);
            source->SetStopTime(start + Seconds(f == 0 ? phase : 2 * phase));
        }
    }
    Simulator::Stop(start + Seconds(2 * phase + 0.5));
    Simulator::Run();

    std::cout << "Three UDP flows into 100 Mbps: A1 (" << rates[0] << ") and A2 (" << rates[1]
              << ") in class A, B1 (" << rates[2] << ") in class B; A1 stops after " << phase
              << " s\n\n"
              << std::left << std::setw(13) << "" << std::setw(44) << "all three flows (expected)"
              << "without A1 (expected)\n"
              << std::setw(13) << "scheduler" << std::right;
    for (const char* flow : {"A1", "A2", "B1"})
    {
        std::cout << std::setw(7) << flow << "  ";
    }
    std::cout << std::setw(17) << "";
    for (const char* flow : {"A2", "B1"})
    {
        std::cout << std::setw(7) << flow << "  ";
    }
    std::cout << "\n";
    bool ok = true;
    for (size_t n = 0; n < nets.size(); n++)
    {
        std::cout << std::left << std::setw(13) << VARIANTS[n].scheduler.name << std::right
                  << std::fixed << std::setprecision(1);
        for (int p = 0; p < 2; p++)
        {
            uint64_t total = 0;
            for (uint32_t f = 0; f < FLOWS; f++)
            {
                total += received[n][f][p];
            }
            std::string expected;
            for (uint32_t f = (p == 0 ? 0 : 1); f < FLOWS; f++)
            {
                double share = total ? double(received[n][f][p]) / total : 0;
                double want = VARIANTS[n].expected[p][f];
                std::cout << std::setw(7) << share * 100 << " %";
                expected += (expected.empty() ? "" : "/") +
                            std::to_string(static_cast<int>(std::lround(want * 100)));
                ok &= std::abs(share - want) <= 0.05 * want;
            }
            std::cout << "  (" << expected << ")" << (p == 0 ? "     " : "");
        }
        std::cout << "\n";
    }
    std::cout << "\nDropped in the ingress for running ahead (A1, A2, B1):";
    for (size_t n = 0; n < nets.size(); n++)
    {
        std::cout << (n ? "; " : " ") << VARIANTS[n].scheduler.name << " ";
        for (uint32_t f = 0; f < FLOWS; f++)
        {
            std::cout << (f ? ", " : "") << ReadP4Register(nets[n].sw, "ahead_drops", f);
        }
    }
    std::cout << "\nDropped by the full queues: ";
    for (size_t n = 0; n < nets.size(); n++)
    {
        std::cout << (n ? ", " : "") << VARIANTS[n].scheduler.name << " " << QueueDrops(nets[n]);
    }
    std::cout << "\n";
    Simulator::Destroy();
    return Check(ok,
                 "each flow got its expected share in both phases, within 5 %: without A1, "
                 "flat STFQ gives B1 two thirds, HPFQ keeps half of the port for class A");
}
