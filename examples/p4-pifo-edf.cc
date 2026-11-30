/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * Earliest deadline first (EDF) with a PIFO, and on switches without PIFOs:
 * SP-PIFO and AIFO.
 *
 *   host0 (class 0, deadline 1 ms) ──1 Gbps──┐
 *   host1 (class 1, deadline 2 ms) ──1 Gbps──┼── P4 switch ──100 Mbps──> host3
 *   host2 (class 2, deadline 4 ms) ──1 Gbps──┘
 *
 * Each of hosts 0 to 2 sends a UDP flow to host3 with random times between the
 * packets (Poisson arrivals), 15, 30 and 45 Mbps: the port to host3 is busy
 * about 94 % of the time, and its queue grows and shrinks at random. The P4
 * program (edf.p4) gives each packet the rank EDF asks for: its arrival time
 * plus the deadline of its class, the time by which it must leave the queue.
 * The egress counts per class the packets that waited longer (late).
 *
 * The example builds this network four times, side by side in one simulation,
 * with the same packets, and serves the ranks in four ways:
 *   FIFO     the priority queues, all packets in queue 0: the ranks do nothing
 *   SP-PIFO  the ranks go to the 8 priority queues by SP-PIFO (sp_pifo.p4)
 *   AIFO     one FIFO; the ranks decide which packets enter it (aifo.p4)
 *   PIFO     ns3::P4PifoScheduler: the smallest rank leaves first
 * A packet misses its deadline if it is late or lost; it prints, per class, the
 * share of the packets that missed it, and their time in the queue.
 *
 * What to expect: the FIFO makes every class wait alike, so class 0 misses
 * most. EDF meets every deadline that can be met at all; when a burst makes
 * that impossible, it spreads the misses over the classes. SP-PIFO's bounds
 * settle into one class per priority, which is strict priority: classes 0 and
 * 1 never miss, class 2 misses more than with EDF. AIFO reorders nothing: it
 * drops class 2 when the queue grows, which shortens the wait of all classes a
 * little.
 */

#include "pifo-example.h"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <vector>

using namespace ns3;
using namespace p4sim_example;

NS_LOG_COMPONENT_DEFINE("P4PifoEdf");

namespace
{

const uint32_t BOTTLENECK = 3; ///< the port of the switch to host3
const uint32_t CLASSES = 3;

/// A class: its deadline is in the flow table (flowtable_0.txt)
struct TrafficClass
{
    double deadlineMs; ///< as in the flow table
    const char* rate;  ///< of its flow
};

const TrafficClass TRAFFIC_CLASSES[CLASSES] = {{1, "15Mbps"}, {2, "30Mbps"}, {4, "45Mbps"}};

} // namespace

int
main(int argc, char* argv[])
{
    double seconds = 2.0;
    CommandLine cmd;
    cmd.AddValue("seconds", "How long the flows send", seconds);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(seconds <= 0, "--seconds must be above 0");

    const Time start = Seconds(0.1);
    std::vector<PifoNetwork> nets;
    std::vector<std::vector<uint64_t>> sent(std::size(RANK_SCHEDULERS),
                                            std::vector<uint64_t>(CLASSES));
    for (size_t n = 0; n < std::size(RANK_SCHEDULERS); n++)
    {
        nets.push_back(BuildPifoNetwork("edf", 4, RANK_SCHEDULERS[n], MicroSeconds(10)));
        PifoNetwork& net = nets.back();
        for (uint32_t c = 0; c < CLASSES; c++)
        {
            uint16_t port = 5000 + c; // the class in the flow table
            PacketSinkHelper sink("ns3::UdpSocketFactory",
                                  InetSocketAddress(Ipv4Address::GetAny(), port));
            sink.Install(net.hosts.Get(3));
            // The same stream in every network: the same packets at the same times
            Ptr<PoissonSource> source =
                CreateObject<PoissonSource>(InetSocketAddress(net.interfaces.GetAddress(3), port),
                                            DataRate(TRAFFIC_CLASSES[c].rate),
                                            c,
                                            &sent[n][c]);
            net.hosts.Get(c)->AddApplication(source);
            source->SetStartTime(start);
            source->SetStopTime(start + Seconds(seconds));
        }
    }
    Simulator::Stop(start + Seconds(seconds + 0.5));
    Simulator::Run();

    std::cout << "EDF: three UDP flows of 15, 30 and 45 Mbps into 100 Mbps, four switches "
                 "side by side\n\n"
              << "scheduler  class  deadline      sent   missed: late   lost   share"
              << "   time in queue (ms): mean     max\n";
    // missed[n][c]: the share of the packets of class c that missed the deadline
    std::vector<std::vector<double>> missed(nets.size(), std::vector<double>(CLASSES));
    for (size_t n = 0; n < nets.size(); n++)
    {
        for (uint32_t c = 0; c < CLASSES; c++)
        {
            Ptr<P4SwitchNetDevice> sw = nets[n].sw;
            uint64_t left = ReadP4Register(sw, "packets", c);
            uint64_t late = ReadP4Register(sw, "late", c);
            uint64_t lost = sent[n][c] - left;
            missed[n][c] = sent[n][c] ? double(late + lost) / sent[n][c] : 0;
            double mean = left ? ReadP4Register(sw, "queue_time", c) / 1e6 / left : 0;
            std::cout << std::left << std::setw(11) << (c == 0 ? nets[n].scheduler.name : "")
                      << std::right << std::setw(5) << c << std::fixed << std::setprecision(0)
                      << std::setw(7) << TRAFFIC_CLASSES[c].deadlineMs << " ms" << std::setw(10)
                      << sent[n][c] << std::setw(15) << late << std::setw(7) << lost
                      << std::setprecision(1) << std::setw(7) << missed[n][c] * 100 << " %"
                      << std::setprecision(2) << std::setw(27) << mean << std::setw(8)
                      << ReadP4Register(sw, "max_queue_time", c) / 1e6 << "\n";
        }
    }
    Simulator::Destroy();

    // The largest share of missed deadlines in a class
    std::vector<double> worst(nets.size());
    std::cout << "\nThe class that missed most:";
    for (size_t n = 0; n < nets.size(); n++)
    {
        worst[n] = *std::max_element(missed[n].begin(), missed[n].end());
        std::cout << (n ? ", " : " ") << nets[n].scheduler.name << " " << std::setprecision(1)
                  << worst[n] * 100 << " %";
    }
    std::cout << "\n";

    // FIFO 0, SP-PIFO 1, AIFO 2, PIFO 3
    return Check(worst[3] * 2 < worst[0] && worst[1] < worst[0] && worst[2] < worst[0],
                 "the class that missed most missed less than half as often with the PIFO as "
                 "with the FIFO, and less often with SP-PIFO and with AIFO");
}
