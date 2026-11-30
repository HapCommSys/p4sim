/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/*
 * The queue schedulers of v1model switches (P4QueueScheduler, the attribute
 * QueueScheduler). Host 0 sends into port 0 at 10 Gbps; port 1 links to the
 * receiver at 100 Mbps, so the frames queue up. The program takes the priority
 * from the EtherType.
 * - The default is strict priority, which the attribute can also name; it
 *   counts the frames that its full queues drop.
 */

#include "ns3/core-module.h"
#include "ns3/eth-net-device.h"
#include "ns3/network-module.h"
#include "ns3/p4-core-v1model.h"
#include "ns3/p4-queue-scheduler.h"
#include "ns3/p4-switch-core.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/test.h"

#include <vector>

using namespace ns3;

namespace
{

/// A frame that reached the receiver
struct Arrival
{
    Time time;         ///< when it arrived
    uint16_t protocol; ///< its EtherType
    uint32_t size;     ///< its size with the Ethernet header
};

/// Records a frame that reached the receiver
void
Record(std::vector<Arrival>* arrivals, Ptr<const Packet> frame)
{
    EthernetHeader eth;
    frame->PeekHeader(eth);
    arrivals->push_back({Simulator::Now(), eth.GetLengthType(), frame->GetSize()});
}

/// The settings of a network
struct Options
{
    std::string scheduler;   ///< QueueScheduler; empty: the default
    std::string program;     ///< the BMv2 JSON, in test/p4src
    uint32_t queueSize{128}; ///< QueueBufferSize
};

/// The switch and its two hosts
struct Network
{
    Ptr<P4SwitchNetDevice> sw;                ///< the switch
    Ptr<SwitchedEthernetHostDevice> sender;   ///< on port 0, 10 Gbps
    Ptr<SwitchedEthernetHostDevice> receiver; ///< on port 1, 100 Mbps
};

Network
BuildNetwork(const Options& o, std::vector<Arrival>* arrivals)
{
    Network net;
    Ptr<Node> switchNode = CreateObject<Node>();
    net.sw = CreateObject<P4SwitchNetDevice>();
    net.sw->SetAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_V1MODEL));
    net.sw->SetAttribute("JsonPath",
                         StringValue(std::string(NS_TEST_SOURCEDIR) + "/p4src/" + o.program));
    net.sw->SetAttribute("FlowTablePath", StringValue(""));
    net.sw->SetAttribute("QueueBufferSize", UintegerValue(o.queueSize));
    if (!o.scheduler.empty())
    {
        net.sw->SetAttribute("QueueScheduler", StringValue(o.scheduler));
    }
    switchNode->AddDevice(net.sw);

    const char* macs[] = {"00:00:00:00:00:10", "00:00:00:00:00:01"};
    const char* rates[] = {"10Gbps", "100Mbps"};
    for (uint32_t i = 0; i < 2; i++)
    {
        Ptr<SwitchedEthernetChannel> channel = CreateObject<SwitchedEthernetChannel>();
        channel->SetAttribute("DataRate", DataRateValue(DataRate(rates[i])));
        net.sw->Attach(channel);
        Ptr<Node> node = CreateObject<Node>();
        Ptr<SwitchedEthernetHostDevice> host = CreateObject<SwitchedEthernetHostDevice>();
        host->SetAddress(Mac48Address(macs[i]));
        node->AddDevice(host);
        host->Attach(channel);
        (i == 0 ? net.sender : net.receiver) = host;
    }
    net.receiver->TraceConnectWithoutContext("MacRx", MakeBoundCallback(&Record, arrivals));
    net.sw->Initialize();
    return net;
}

/// Host \p from sends a frame of \p payload bytes with EtherType \p protocol to \p to
void
SendFrame(Ptr<SwitchedEthernetHostDevice> from, Address to, uint32_t payload, uint16_t protocol)
{
    from->Send(Create<Packet>(payload), to, protocol);
}

/// At 1 us, the sender sends \p n frames back to back, frame k with 200 + k bytes
/// and EtherType \p protocol(k): frames 1 to n - 1 wait in the switch while frame 0
/// takes 17 us at 100 Mbps
template <typename F>
void
SendBurst(const Network& net, uint32_t n, F protocol)
{
    for (uint32_t k = 0; k < n; k++)
    {
        Simulator::Schedule(MicroSeconds(1),
                            &SendFrame,
                            net.sender,
                            net.receiver->GetAddress(),
                            200 + k,
                            protocol(k));
    }
}

} // namespace

/**
 * \ingroup p4sim-tests
 * Without the attribute, and with it naming the type, a switch has strict
 * priority; its full queue drops the arriving frames and counts them.
 */
class StrictPrioritySchedulerTestCase : public TestCase
{
  public:
    /// \param named QueueScheduler names the type (else the default)
    explicit StrictPrioritySchedulerTestCase(bool named)
        : TestCase(std::string("strict priority is the default") +
                   (named ? ", also by its name" : "") + "; it counts its drops"),
          m_named(named)
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.program = "priority/priority_v1model.json";
        o.queueSize = 4;
        if (m_named)
        {
            o.scheduler = "ns3::P4StrictPriorityScheduler";
        }
        Network net = BuildNetwork(o, &arrivals);
        Ptr<P4QueueScheduler> scheduler = net.sw->GetV1ModelCore()->GetQueueScheduler();
        NS_TEST_ASSERT_MSG_EQ(scheduler->GetInstanceTypeId().GetName(),
                              "ns3::P4StrictPriorityScheduler",
                              "Not the default scheduler");
        // 10 frames of priority 0: frame 0 leaves at once, 4 wait, 5 are dropped
        SendBurst(net, 10, [](uint32_t) { return uint16_t{0x8800}; });
        Simulator::Stop(MilliSeconds(5));
        Simulator::Run();
        NS_TEST_EXPECT_MSG_EQ(arrivals.size(), 5, "Not frames 0 to 4");
        for (size_t j = 0; j < arrivals.size(); j++)
        {
            NS_TEST_EXPECT_MSG_EQ(arrivals[j].size, 14 + 200 + j, "Not in their order");
        }
        NS_TEST_EXPECT_MSG_EQ(scheduler->GetDrops(), 5, "The drops were not counted");
        Simulator::Destroy();
    }

    bool m_named; ///< QueueScheduler names the type
};

/**
 * \ingroup p4sim-tests
 * The queue schedulers of v1model switches
 */
static class P4QueueSchedulerTestSuite : public TestSuite
{
  public:
    P4QueueSchedulerTestSuite()
        : TestSuite("p4-queue-scheduler", TestSuite::Type::UNIT)
    {
        AddTestCase(new StrictPrioritySchedulerTestCase(false), P4SIM_TEST_QUICK);
        AddTestCase(new StrictPrioritySchedulerTestCase(true), P4SIM_TEST_QUICK);
    }
} g_p4QueueSchedulerTestSuite;
