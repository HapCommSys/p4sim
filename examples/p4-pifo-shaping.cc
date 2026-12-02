/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * Shaping with a PIFO tree (QueueScheduler ns3::P4PifoTreeScheduler with a
 * token bucket, NodeRates): strict priority for a class, with a rate limit.
 *
 *   host0 (flow A1, class A) ──1 Gbps──┐
 *                                     ├── P4 switch ──100 Mbps──> host2
 *   host1 (flow B1, class B) ──1 Gbps──┘
 *
 * Hosts 0 and 1 each send a UDP flow of 80 Mbps to host2 with random times
 * between the packets (Poisson arrivals). After --phase seconds B1 stops; A1
 * goes on for another --phase seconds. Each port of the switch has a PIFO tree
 * root(a,b), and shaping.p4 gives class A priority at the root; the scheduler
 * keeps at most 32 packets per class in the queues (NodeLimits=a:32,b:32). The
 * example builds the network twice, side by side in one simulation, with the
 * same packets:
 *
 *   priority            no rate limit: A takes what it sends, B the rest
 *   priority + shaping  A is shaped to --limit by the token bucket of node a
 *                       (NodeRates=a:<limit>:<burst>): the root schedules A no
 *                       faster; the P4 program has no rate-limiter code
 *
 * While both send, shaping holds A to the limit and B gets the rest of the
 * port. Without B, A still gets only the limit and the port is idle most of the
 * time: a shaper is not work-conserving, unlike a weight, which would give A
 * the whole port. The rates are those of the Ethernet frames, which the bucket
 * counts. --burst lets that many bytes of A pass at once after an idle time;
 * it does not change the rates over a window.
 */

#include "pifo-example.h"

#include "ns3/p4-pifo-tree-scheduler.h"

#include <array>
#include <cmath>
#include <iomanip>
#include <iterator>
#include <vector>

using namespace ns3;
using namespace p4sim_example;

NS_LOG_COMPONENT_DEFINE("P4PifoShaping");

namespace
{

const uint32_t FLOWS = 2;
/// The rate of the port to host2 (BuildPifoNetwork), in Mbps of frames
const double PORT_MBPS = 100;
/// UDP, IPv4 and Ethernet headers of a packet
const uint32_t HEADER_BYTES = 8 + 20 + 14;
/// The packets of a class in the queues at most (NodeLimits); the tree's buffer
/// (QueueBufferSize, 128 packets) holds those of both classes
const uint32_t CLASS_LIMIT = 32;

/// A network: its name, and whether class A is shaped
struct Variant
{
    const char* name; ///< as printed
    bool shaped;      ///< class A has the rate limit
};

const Variant VARIANTS[] = {{"priority", false}, {"priority + shaping", true}};

/// The two measurement windows: [from, to) of each phase
Time g_window[2][2];

/// Copy the packets sent so far, \p sent, into \p snapshot
void
Snapshot(const uint64_t* sent, uint64_t* snapshot)
{
    *snapshot = *sent;
}

/// Count the frame bytes of a packet that reached the receiver in its window
void
Received(uint64_t* bytes, Ptr<const Packet> packet, const Address&)
{
    Time now = Simulator::Now();
    for (int phase = 0; phase < 2; phase++)
    {
        if (now >= g_window[phase][0] && now < g_window[phase][1])
        {
            bytes[phase] += packet->GetSize() + HEADER_BYTES;
        }
    }
}

} // namespace

int
main(int argc, char* argv[])
{
    std::string rate = "80Mbps";
    std::string limit = "30Mbps";
    double phase = 1.0;
    uint32_t burst = 0;
    CommandLine cmd;
    cmd.AddValue("rate", "Data rate of each flow", rate);
    cmd.AddValue("limit", "The rate limit of class A, of its Ethernet frames", limit);
    cmd.AddValue("burst", "The burst of class A's token bucket, in bytes", burst);
    cmd.AddValue("phase", "Seconds with both flows, then seconds without B1", phase);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(phase <= 0.3, "--phase must be above 0.3");
    const double limitBps = static_cast<double>(DataRate(limit).GetBitRate());
    NS_ABORT_MSG_IF(limitBps < 1e5, "--limit must be at least 100kbps");
    // The schedulers of the two networks: the same tree and limits, and with
    // shaping the token bucket of node a
    const std::string limits =
        "NodeLimits=a:" + std::to_string(CLASS_LIMIT) + ",b:" + std::to_string(CLASS_LIMIT);
    const std::string schedulers[] = {"ns3::P4PifoTreeScheduler[Tree=root(a,b)|" + limits + "]",
                                      "ns3::P4PifoTreeScheduler[Tree=root(a,b)|NodeRates=a:" +
                                          limit + ":" + std::to_string(burst) + "|" + limits + "]"};

    const Time start = Seconds(0.1);
    const Time settle = Seconds(0.2); // after the start and after B1 stops
    for (int p = 0; p < 2; p++)
    {
        g_window[p][0] = start + Seconds(p * phase) + settle;
        g_window[p][1] = start + Seconds((p + 1) * phase);
    }
    const double windowSeconds = phase - settle.GetSeconds();

    std::vector<PifoNetwork> nets;
    // received[n][f][phase]: frame bytes; sent[n][f]: packets
    std::vector<std::vector<std::array<uint64_t, 2>>> received(
        std::size(VARIANTS),
        std::vector<std::array<uint64_t, 2>>(FLOWS));
    std::vector<std::vector<uint64_t>> sent(std::size(VARIANTS), std::vector<uint64_t>(FLOWS));
    // The packets each flow sent by the start and the end of each window (the
    // same in both networks)
    uint64_t sentAt[FLOWS][2][2] = {};
    for (uint32_t f = 0; f < FLOWS; f++)
    {
        for (int p = 0; p < 2; p++)
        {
            for (int edge = 0; edge < 2; edge++)
            {
                Simulator::Schedule(g_window[p][edge], &Snapshot, &sent[0][f], &sentAt[f][p][edge]);
            }
        }
    }
    for (size_t n = 0; n < std::size(VARIANTS); n++)
    {
        const RankScheduler scheduler = {"PIFO tree",
                                         schedulers[VARIANTS[n].shaped ? 1 : 0].c_str(),
                                         0};
        nets.push_back(BuildPifoNetwork("shaping", 3, scheduler, MicroSeconds(1)));
        PifoNetwork& net = nets.back();
        for (uint32_t f = 0; f < FLOWS; f++)
        {
            uint16_t port = 5000 + f;
            PacketSinkHelper sink("ns3::UdpSocketFactory",
                                  InetSocketAddress(Ipv4Address::GetAny(), port));
            ApplicationContainer sinkApp = sink.Install(net.hosts.Get(2));
            sinkApp.Get(0)->TraceConnectWithoutContext(
                "Rx",
                MakeBoundCallback(&Received, received[n][f].data()));
            // The same stream in both networks: the same packets at the same times
            Ptr<PoissonSource> source =
                CreateObject<PoissonSource>(InetSocketAddress(net.interfaces.GetAddress(2), port),
                                            DataRate(rate),
                                            f,
                                            &sent[n][f]);
            net.hosts.Get(f)->AddApplication(source);
            source->SetStartTime(start);
            source->SetStopTime(start + Seconds(f == 1 ? phase : 2 * phase));
        }
    }
    Simulator::Stop(start + Seconds(2 * phase + 0.5));
    Simulator::Run();

    auto mbps = [windowSeconds](uint64_t bytes) { return bytes * 8 / windowSeconds / 1e6; };
    // What each flow sent in each window, in frames
    double offered[FLOWS][2];
    for (uint32_t f = 0; f < FLOWS; f++)
    {
        for (int p = 0; p < 2; p++)
        {
            offered[f][p] = mbps((sentAt[f][p][1] - sentAt[f][p][0]) *
                                 (PoissonSource::PACKET_SIZE + HEADER_BYTES));
        }
    }
    std::cout << "Two UDP flows of " << rate << " into 100 Mbps: A1 in class A, which has "
              << "priority, B1 in class B; B1 stops after " << phase << " s. Rates of the "
              << "Ethernet frames in Mbps; with shaping, class A is limited to " << limit << ".\n\n"
              << std::left << std::setw(20) << "" << std::setw(37) << "both flows (expected A1)"
              << "without B1 (expected A1)\n"
              << std::setw(20) << "network" << std::right << std::setw(8) << "A1" << std::setw(8)
              << "B1" << std::setw(8) << "port" << std::setw(13) << "" << std::setw(8) << "A1"
              << std::setw(8) << "port" << "\n";
    bool ok = true;
    for (size_t n = 0; n < nets.size(); n++)
    {
        std::cout << std::left << std::setw(20) << VARIANTS[n].name << std::right << std::fixed
                  << std::setprecision(1);
        for (int p = 0; p < 2; p++)
        {
            double want =
                VARIANTS[n].shaped ? std::min(limitBps / 1e6, offered[0][p]) : offered[0][p];
            double a = mbps(received[n][0][p]);
            double b = mbps(received[n][1][p]);
            if (p == 0)
            {
                std::cout << std::setw(8) << a << std::setw(8) << b;
            }
            else
            {
                std::cout << std::setw(8) << a;
            }
            std::cout << std::setw(8) << a + b << "  (" << std::setw(5) << want << ")"
                      << (p == 0 ? "    " : "");
            // A gets what it sent, at most its limit; B the rest of the port, as
            // far as it sent
            ok &= std::abs(a - want) <= 0.02 * want;
            ok &= p == 1 || b >= 0.98 * std::min(offered[1][0], PORT_MBPS - want);
        }
        std::cout << "\n";
    }
    std::cout << "\nDropped for the class limit of " << CLASS_LIMIT << " packets (A, B):";
    std::vector<uint64_t> limitDrops;
    for (size_t n = 0; n < nets.size(); n++)
    {
        Ptr<P4PifoTreeScheduler> tree =
            DynamicCast<P4PifoTreeScheduler>(nets[n].sw->GetV1ModelCore()->GetQueueScheduler());
        uint64_t a = tree->GetNodeDrops("a");
        uint64_t b = tree->GetNodeDrops("b");
        limitDrops.push_back(a + b);
        std::cout << (n ? ";" : "") << " " << VARIANTS[n].name << " " << a << ", " << b;
    }
    std::cout << "\nDropped by the full queues: ";
    for (size_t n = 0; n < nets.size(); n++)
    {
        std::cout << (n ? ", " : "") << VARIANTS[n].name << " "
                  << QueueDrops(nets[n]) - limitDrops[n];
    }
    std::cout << "\n";
    Simulator::Destroy();
    return Check(ok,
                 "class A got what it sent, with shaping at most its limit, within 2 %, and B "
                 "the rest of the port, as far as it sent: shaping holds A to the limit even "
                 "when the port has nothing else to send");
}
