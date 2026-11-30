/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * RED with ECN in the egress of a P4 switch: active queue management that
 * signals congestion by marking packets instead of dropping them. The network
 * is in aqm-example.h: two TCP flows through a 100 Mbps port whose queue holds
 * 1000 packets, with a round trip of 20 ms.
 *
 * The egress (red.p4) keeps a moving average of the queue depth that the
 * packets found and, from 30 packets on (3.6 ms at 100 Mbps), marks a growing
 * share of them as congested, all of them from 180 packets on. With ECN (the
 * default) TCP sends ECN-capable packets, the switch marks them (ECN 3), and
 * the senders slow down without losing data. With --ecn=0 the packets are not
 * ECN-capable, and the switch drops them instead. Either way the queue stays
 * short. RED's thresholds lie below the bandwidth-delay product of the flows
 * (165 packets), so when both flows slow down at once the link idles for a
 * while: the goodput depends on when the random marks fall (--RngRun), 74 to
 * 96 Mbps over eight seeds with ns-3.39. The P4 program counts the marks, the
 * drops and the time in the queue, in registers.
 */

#include "aqm-example.h"

using namespace ns3;
using namespace p4sim_example;

NS_LOG_COMPONENT_DEFINE("P4Red");

int
main(int argc, char* argv[])
{
    bool ecn = true;
    double seconds = 10.0;
    CommandLine cmd;
    cmd.AddValue("ecn", "TCP with ECN: the switch marks instead of dropping", ecn);
    cmd.AddValue("seconds", "How long the TCP flows send, more than 1", seconds);
    cmd.Parse(argc, argv);
    if (seconds <= 1)
    {
        std::cerr << "--seconds must be more than 1" << std::endl;
        return 1;
    }

    ConfigureAqmTcp();
    Config::SetDefault("ns3::TcpSocketBase::UseEcn", StringValue(ecn ? "On" : "Off"));
    AqmWindow window = MeasurementWindow(seconds);
    AqmResult r;
    AqmNetwork net = BuildAqmNetwork("red");
    StartAqmFlows(net.hosts, net.hosts.Get(2), net.interfaces.GetAddress(2), seconds, window, &r);
    MeasureP4Queue(net.sw, window, &r);
    Simulator::Stop(Seconds(seconds + 1));
    Simulator::Run();
    ReadP4Totals(net.sw, true, &r);

    std::cout << "RED on the 100 Mbps port (30 to 90 packets, gentle), TCP "
              << (ecn ? "with ECN: the switch marks" : "without ECN: the switch drops") << "\n\n";
    PrintAqmResult(r, window, true);

    Simulator::Destroy();
    int failed = Check(r.goodputMbps > 70, "the TCP flows keep the 100 Mbps link mostly busy");
    failed |= Check(r.meanQueueMs < 10, "RED keeps the mean time in the queue below 10 ms");
    if (ecn)
    {
        // Packets that are not ECN-capable (a SYN, in ns-3.49 also a retransmission)
        // are still dropped
        failed |= Check(r.marks > 0 && r.drops * 20 <= r.marks,
                        "with ECN, RED marks packets and drops at most 1 per 20 marks");
    }
    else
    {
        failed |=
            Check(r.drops > 0 && r.marks == 0, "without ECN, RED drops packets and marks none");
    }
    return failed;
}
