// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

/*
 * QueueScheduler Pifo: one PIFO per output port of a v1model switch. Host 0
 * sends into port 0 at 10 Gbps; port 1 links to the receiver at 100 Mbps, so
 * the frames queue up. The program (p4src/pifo) takes the rank from the
 * EtherType, or gives every frame the same rank, or 7 - priority.
 * - The frames leave by rank, of equal ranks in their order of arrival;
 *   enq_qdepth and deq_qdepth count the packets of the PIFO; with a transfer
 *   buffer, the port takes the next packet as it has room.
 * - A full PIFO drops the packet with the largest rank (LargestRank), or the
 *   arriving one (Arriving).
 * - Equivalences: with one rank for all frames the PIFO is the FIFO of a
 *   priority queue, and with rank 7 - priority it is strict priority: the
 *   receiver gets the same frames at the same times.
 * - The rank field by its name (RankField), the commands that do not apply to
 *   PIFOs, and a program swap to a program with another rank field.
 */

#include "ns3/core-module.h"
#include "ns3/eth-net-device.h"
#include "ns3/network-module.h"
#include "ns3/p4-core-v1model.h"
#include "ns3/p4-switch-core.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/test.h"

#include <algorithm>
#include <fstream>
#include <sstream>
#include <tuple>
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
    uint32_t enqDepth; ///< enq_qdepth, from its source address
    uint32_t deqDepth; ///< deq_qdepth, from its source address

    bool operator==(const Arrival& o) const
    {
        return time == o.time && protocol == o.protocol && size == o.size &&
               enqDepth == o.enqDepth && deqDepth == o.deqDepth;
    }
};

/// Records a frame that reached the receiver
void
Record(std::vector<Arrival>* arrivals, Ptr<const Packet> frame)
{
    EthernetHeader eth;
    frame->PeekHeader(eth);
    uint8_t mac[6];
    eth.GetSource().CopyTo(mac);
    uint64_t src = 0;
    for (uint8_t b : mac)
    {
        src = (src << 8) | b;
    }
    // 5w0 ++ enq_qdepth (19 bits) ++ 5w0 ++ deq_qdepth (19 bits)
    arrivals->push_back({Simulator::Now(),
                         eth.GetLengthType(),
                         frame->GetSize(),
                         static_cast<uint32_t>((src >> 24) & 0x7FFFF),
                         static_cast<uint32_t>(src & 0x7FFFF)});
}

/// The settings of a network
struct Options
{
    bool pifo{true};             ///< QueueScheduler Pifo, else StrictPriority
    std::string program{"pifo"}; ///< "pifo" (pifo_v1model) or "pifo_swap"
    uint32_t queueSize{128};     ///< QueueBufferSize
    bool arrivingDrop{false};    ///< PifoDropPolicy Arriving, else LargestRank
    uint32_t transferBuffer{0};  ///< TransferBufferSize
    bool enableSwap{false};      ///< EnableSwap
    uint8_t rankMode{0};         ///< register MyIngress.rank_mode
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
    net.sw->SetAttribute(
        "JsonPath",
        StringValue(std::string(NS_TEST_SOURCEDIR) + "/p4src/pifo/" + o.program + "_v1model.json"));
    net.sw->SetAttribute("FlowTablePath", StringValue(""));
    net.sw->SetAttribute("QueueBufferSize", UintegerValue(o.queueSize));
    net.sw->SetAttribute("QueueScheduler", StringValue(o.pifo ? "Pifo" : "StrictPriority"));
    net.sw->SetAttribute("PifoDropPolicy",
                         StringValue(o.arrivingDrop ? "Arriving" : "LargestRank"));
    net.sw->SetAttribute("EnableSwap", BooleanValue(o.enableSwap));
    if (o.transferBuffer > 0)
    {
        net.sw->SetAttribute("TransferBufferSize", UintegerValue(o.transferBuffer));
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
    if (o.program == "pifo")
    {
        net.sw->GetCore()->register_write(0, "MyIngress.rank_mode", 0, bm::Data(o.rankMode));
    }
    return net;
}

/// The EtherType that carries \p rank (bits 7:4) and \p priority (bits 2:0)
uint16_t
Protocol(uint32_t rank, uint32_t priority)
{
    return static_cast<uint16_t>(0x8800 | (rank << 4) | priority);
}

/// Host \p from sends a frame of \p payload bytes with EtherType \p protocol to \p to
void
SendFrame(Ptr<SwitchedEthernetHostDevice> from, Address to, uint32_t payload, uint16_t protocol)
{
    from->Send(Create<Packet>(payload), to, protocol);
}

/// The ranks of the burst that most cases send, frame k with 200 + k bytes
const std::vector<uint32_t> BURST_RANKS = {5, 3, 9, 3, 1, 7, 0, 3, 8, 2};

/// Sends the burst at 1 us: the sender puts it on its 10 Gbps link back to back,
/// so frames 1 to 9 wait in the switch while frame 0 takes 17 us at 100 Mbps
void
SendBurst(const Network& net)
{
    for (uint32_t k = 0; k < BURST_RANKS.size(); k++)
    {
        Simulator::Schedule(MicroSeconds(1),
                            &SendFrame,
                            net.sender,
                            net.receiver->GetAddress(),
                            200 + k,
                            Protocol(BURST_RANKS[k], 0));
    }
}

/// The frame numbers (k) of the frames that arrived, from their sizes
std::vector<uint32_t>
FrameNumbers(const std::vector<Arrival>& arrivals)
{
    std::vector<uint32_t> ks;
    for (const Arrival& a : arrivals)
    {
        ks.push_back(a.size - 14 - 200);
    }
    return ks;
}

/// Frames \p ks sorted by (rank, k): the order of a PIFO
std::vector<uint32_t>
ByRank(std::vector<uint32_t> ks, const std::vector<uint32_t>& ranks)
{
    std::stable_sort(ks.begin(), ks.end(), [&ranks](uint32_t a, uint32_t b) {
        return std::tie(ranks[a], a) < std::tie(ranks[b], b);
    });
    return ks;
}

/// "0 6 4 ..."
std::string
Str(const std::vector<uint32_t>& v)
{
    std::ostringstream s;
    for (uint32_t x : v)
    {
        s << x << " ";
    }
    return s.str();
}

/// A pseudo-random sequence for the equivalence cases (the same in every run)
class Lcg
{
  public:
    /// The next number in [0, n)
    uint32_t Next(uint32_t n)
    {
        m_state = m_state * 6364136223846793005ULL + 1442695040888963407ULL;
        return static_cast<uint32_t>((m_state >> 33) % n);
    }

  private:
    uint64_t m_state{12345}; ///< the state
};

} // namespace

/**
 * \ingroup p4sim-tests
 * The burst leaves by rank: frame 0 at once, the others in the order of their
 * ranks, of equal ranks in their order of arrival. Without a transfer buffer,
 * enq_qdepth and deq_qdepth count the packets of the PIFO; with a transfer
 * buffer of one frame, the port takes frame 1 as soon as it arrives.
 */
class PifoOrderTestCase : public TestCase
{
  public:
    /// \param transferBuffer TransferBufferSize
    explicit PifoOrderTestCase(uint32_t transferBuffer)
        : TestCase("the frames leave by rank, of equal ranks in their order" +
                   std::string(transferBuffer ? ", with a transfer buffer of one frame" : "")),
          m_transferBuffer(transferBuffer)
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.transferBuffer = m_transferBuffer;
        Network net = BuildNetwork(o, &arrivals);
        NS_TEST_ASSERT_MSG_EQ(net.sw->GetV1ModelCore()->GetRankField(),
                              "scalars.metadata_t.rank",
                              "The rank field was not found by its name");
        SendBurst(net);
        Simulator::Stop(MilliSeconds(5));
        Simulator::Run();

        std::vector<uint32_t> expected = {0};
        std::vector<uint32_t> rest;
        for (uint32_t k = 1; k < BURST_RANKS.size(); k++)
        {
            rest.push_back(k);
        }
        if (m_transferBuffer > 0)
        {
            expected.push_back(1); // the port takes it into its transfer buffer at once
            rest.erase(rest.begin());
        }
        for (uint32_t k : ByRank(rest, BURST_RANKS))
        {
            expected.push_back(k);
        }
        std::vector<uint32_t> got = FrameNumbers(arrivals);
        NS_TEST_EXPECT_MSG_EQ(Str(got), Str(expected), "The frames did not leave by rank");
        if (m_transferBuffer == 0 && arrivals.size() == BURST_RANKS.size())
        {
            for (size_t j = 0; j < arrivals.size(); j++)
            {
                uint32_t k = got[j];
                // frame 0 found an empty PIFO and left it empty; frame k > 0 found
                // frames 1 to k - 1; the j-th frame to leave left 9 - j behind
                uint32_t enqDepth = k == 0 ? 0 : k - 1;
                uint32_t deqDepth = j == 0 ? 0 : 9 - j;
                NS_TEST_EXPECT_MSG_EQ(arrivals[j].enqDepth, enqDepth, "enq_qdepth of frame " << k);
                NS_TEST_EXPECT_MSG_EQ(arrivals[j].deqDepth, deqDepth, "deq_qdepth of frame " << k);
            }
        }
        Simulator::Destroy();
    }

    uint32_t m_transferBuffer; ///< TransferBufferSize
};

/**
 * \ingroup p4sim-tests
 * A PIFO of 4 packets: frames 1 to 9 of the burst arrive while frame 0 is sent.
 * LargestRank keeps the 4 smallest ranks it has seen (a frame with a rank not
 * below the largest queued one is dropped, else the largest queued one);
 * Arriving keeps frames 1 to 4. Either way 5 frames are dropped.
 */
class PifoDropTestCase : public TestCase
{
  public:
    /// \param arriving PifoDropPolicy Arriving, else LargestRank
    explicit PifoDropTestCase(bool arriving)
        : TestCase(std::string("a full PIFO drops ") +
                   (arriving ? "the arriving frame (Arriving)" : "the largest rank (LargestRank)")),
          m_arriving(arriving)
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.queueSize = 4;
        o.arrivingDrop = m_arriving;
        Network net = BuildNetwork(o, &arrivals);
        SendBurst(net);
        Simulator::Stop(MilliSeconds(5));
        Simulator::Run();

        // The reference: the PIFO of frames 1 to 9, as a plain list
        std::vector<uint32_t> queued;
        for (uint32_t k = 1; k < BURST_RANKS.size(); k++)
        {
            if (queued.size() < 4)
            {
                queued.push_back(k);
                continue;
            }
            if (m_arriving)
            {
                continue;
            }
            auto largest =
                std::max_element(queued.begin(), queued.end(), [](uint32_t a, uint32_t b) {
                    return std::tie(BURST_RANKS[a], a) < std::tie(BURST_RANKS[b], b);
                });
            if (BURST_RANKS[k] < BURST_RANKS[*largest])
            {
                *largest = k;
            }
        }
        std::vector<uint32_t> expected = {0};
        for (uint32_t k : ByRank(queued, BURST_RANKS))
        {
            expected.push_back(k);
        }
        NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(arrivals)),
                              Str(expected),
                              "The wrong frames were kept");
        NS_TEST_EXPECT_MSG_EQ(net.sw->GetV1ModelCore()->GetPifoDrops(),
                              5,
                              "The drops were not counted");
        Simulator::Destroy();
    }

    bool m_arriving; ///< PifoDropPolicy Arriving
};

/**
 * \ingroup p4sim-tests
 * The same frames through strict priority and through PIFOs give the same
 * arrivals: \p constantRank: all frames priority 0 and one rank, a FIFO, also
 * when it is full (a PIFO drops the arriving frame of the largest rank, as a
 * tail drop); else: random priorities and rank 7 - priority, in queues large
 * enough to drop nothing.
 */
class PifoEquivalenceTestCase : public TestCase
{
  public:
    /**
     * \param constantRank one rank for all frames (else 7 - priority)
     * \param arriving PifoDropPolicy Arriving
     */
    PifoEquivalenceTestCase(bool constantRank, bool arriving)
        : TestCase(constantRank ? std::string("one rank for all frames is the FIFO of a priority "
                                              "queue, when full too (") +
                                      (arriving ? "Arriving)" : "LargestRank)")
                                : "rank 7 - priority is strict priority"),
          m_constantRank(constantRank),
          m_arriving(arriving)
    {
    }

  private:
    /// One run: the frames that arrived
    std::vector<Arrival> Run(bool pifo)
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.pifo = pifo;
        o.queueSize = m_constantRank ? 16 : 2000;
        o.arrivingDrop = m_arriving;
        o.rankMode = m_constantRank ? 1 : 2;
        Network net = BuildNetwork(o, &arrivals);
        Lcg lcg;
        Time t = MicroSeconds(1);
        for (uint32_t k = 0; k < 400; k++)
        {
            uint32_t payload = 64 + lcg.Next(1300);
            uint32_t priority = m_constantRank ? 0 : lcg.Next(8);
            Simulator::Schedule(t,
                                &SendFrame,
                                net.sender,
                                net.receiver->GetAddress(),
                                payload,
                                Protocol(0, priority));
            // A load of about 1.3 times the 100 Mbps of the port with one rank
            // (the FIFO drops), 3.4 times with priorities (queues that drop nothing)
            t += NanoSeconds(m_constantRank ? lcg.Next(90000) : 2000 + lcg.Next(30000));
        }
        Simulator::Stop(Seconds(1));
        Simulator::Run();
        m_drops = pifo ? net.sw->GetV1ModelCore()->GetPifoDrops() : m_drops;
        Simulator::Destroy();
        return arrivals;
    }

    void DoRun() override
    {
        std::vector<Arrival> strict = Run(false);
        std::vector<Arrival> pifo = Run(true);
        NS_TEST_EXPECT_MSG_GT(strict.size(), 100, "Too few frames arrived");
        if (m_constantRank)
        {
            NS_TEST_EXPECT_MSG_LT(strict.size(), 400, "The FIFO should have dropped frames");
            NS_TEST_EXPECT_MSG_EQ(m_drops, 400 - pifo.size(), "The PIFO drops were not counted");
        }
        NS_TEST_ASSERT_MSG_EQ(pifo.size(), strict.size(), "Another number of frames arrived");
        for (size_t j = 0; j < strict.size(); j++)
        {
            // With priorities, enq_qdepth and deq_qdepth count one priority queue
            // there and the whole PIFO here
            bool same = m_constantRank
                            ? pifo[j] == strict[j]
                            : pifo[j].time == strict[j].time && pifo[j].size == strict[j].size &&
                                  pifo[j].protocol == strict[j].protocol;
            if (!same)
            {
                NS_TEST_EXPECT_MSG_EQ(true, false, "Arrival " << j << " differs");
                break;
            }
        }
    }

    bool m_constantRank; ///< one rank for all frames
    bool m_arriving;     ///< PifoDropPolicy Arriving
    uint64_t m_drops{0}; ///< what the PIFOs dropped
};

/**
 * \ingroup p4sim-tests
 * The rank field by its name: "rank" and the full name find metadata_t.rank,
 * and the program that p4-pifo swaps to has other_meta_t.rank; a missing name
 * lists the metadata fields, several matches and more than 64 bits are errors.
 */
class PifoRankFieldTestCase : public TestCase
{
  public:
    PifoRankFieldTestCase()
        : TestCase("RankField finds the field by its name, or says why not")
    {
    }

  private:
    static std::string Read(const std::string& path)
    {
        std::ifstream in(path);
        std::stringstream s;
        s << in.rdbuf();
        return s.str();
    }

    void DoRun() override
    {
        std::string dir = std::string(NS_TEST_SOURCEDIR) + "/p4src/pifo/";
        std::string pifo = Read(dir + "pifo_v1model.json");
        std::string swap = Read(dir + "pifo_swap_v1model.json");
        NS_TEST_ASSERT_MSG_EQ(pifo.empty() || swap.empty(), false, "Cannot read the programs");
        std::string field;
        NS_TEST_EXPECT_MSG_EQ(P4CoreV1model::FindRankField(pifo, "rank", &field), "", "rank");
        NS_TEST_EXPECT_MSG_EQ(field, "scalars.metadata_t.rank", "rank");
        field.clear();
        NS_TEST_EXPECT_MSG_EQ(P4CoreV1model::FindRankField(pifo, "metadata_t.rank", &field),
                              "",
                              "The full name");
        NS_TEST_EXPECT_MSG_EQ(field, "scalars.metadata_t.rank", "The full name");
        NS_TEST_EXPECT_MSG_EQ(P4CoreV1model::FindRankField(swap, "rank", &field), "", "Swap");
        NS_TEST_EXPECT_MSG_EQ(field, "scalars.other_meta_t.rank", "Swap");

        std::string error = P4CoreV1model::FindRankField(pifo, "priority", &field);
        NS_TEST_EXPECT_MSG_NE(error.find("no metadata field \"priority\""),
                              std::string::npos,
                              "A missing field: " << error);
        NS_TEST_EXPECT_MSG_NE(error.find("metadata_t.rank"),
                              std::string::npos,
                              "The message lists the metadata fields: " << error);

        auto program = [](const std::string& fields) {
            return "{\"headers\":[{\"name\":\"scalars\",\"header_type\":\"scalars_0\"}],"
                   "\"header_types\":[{\"name\":\"scalars_0\",\"fields\":[" +
                   fields + "]}]}";
        };
        error = P4CoreV1model::FindRankField(
            program("[\"a_t.rank\",32,false],[\"b_t.rank\",32,false],[\"tmp_0\",8,false]"),
            "rank",
            &field);
        NS_TEST_EXPECT_MSG_NE(error.find("several"), std::string::npos, "Two matches: " << error);
        error = P4CoreV1model::FindRankField(program("[\"a_t.rank\",65,false]"), "rank", &field);
        NS_TEST_EXPECT_MSG_NE(error.find("at most 64"), std::string::npos, "65 bits: " << error);
        error = P4CoreV1model::FindRankField(program("[\"tmp_0\",8,false]"), "tmp_0", &field);
        NS_TEST_EXPECT_MSG_NE(error.find("no metadata field"),
                              std::string::npos,
                              "A temporary is no metadata field: " << error);
    }
};

/**
 * \ingroup p4sim-tests
 * set_queue_depth without a priority sets the capacity of a port's PIFO; with a
 * priority, and set_queue_rate, do not apply to PIFOs and return an error.
 */
class PifoQueueCommandsTestCase : public TestCase
{
  public:
    PifoQueueCommandsTestCase()
        : TestCase("the queue commands with PIFOs")
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Network net = BuildNetwork(Options(), &arrivals);
        P4CoreV1model* core = net.sw->GetV1ModelCore();
        NS_TEST_EXPECT_MSG_EQ(core->GetEgressPriorityQueueDepth(1, 0), 128, "QueueBufferSize");
        NS_TEST_EXPECT_MSG_EQ(core->SetEgressQueueDepth(1, 3), 0, "set_queue_depth 3 1");
        NS_TEST_EXPECT_MSG_EQ(core->GetEgressPriorityQueueDepth(1, 5), 3, "The PIFO of port 1");
        NS_TEST_EXPECT_MSG_EQ(core->SetEgressPriorityQueueDepth(1, 2, 7), 1, "With a priority");
        NS_TEST_EXPECT_MSG_EQ(core->GetEgressPriorityQueueDepth(1, 2), 3, "Unchanged");
        NS_TEST_EXPECT_MSG_EQ(core->SetAllEgressQueueDepths(5), 0, "set_queue_depth 5");
        NS_TEST_EXPECT_MSG_EQ(core->GetEgressPriorityQueueDepth(1, 0), 5, "All PIFOs");
        NS_TEST_EXPECT_MSG_EQ(core->SetAllEgressQueueRates(1000), 1, "set_queue_rate");
        NS_TEST_EXPECT_MSG_EQ(core->SetEgressQueueRate(1, 1000), 1, "set_queue_rate 1000 1");
        Simulator::Destroy();
    }
};

/**
 * \ingroup p4sim-tests
 * A program swap to pifo_swap_v1model, whose rank is other_meta_t.rank, 15
 * minus the rank of pifo_v1model: the switch finds the new field, and the
 * burst leaves in the reverse order of the ranks.
 */
class PifoSwapTestCase : public TestCase
{
  public:
    PifoSwapTestCase()
        : TestCase("a program swap finds the rank field of the new program")
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.enableSwap = true;
        Network net = BuildNetwork(o, &arrivals);
        P4CoreV1model* core = net.sw->GetV1ModelCore();
        std::ifstream in(std::string(NS_TEST_SOURCEDIR) + "/p4src/pifo/pifo_swap_v1model.json");
        std::stringstream json;
        json << in.rdbuf();
        NS_TEST_ASSERT_MSG_EQ(core->load_new_config(json.str()),
                              bm::RuntimeInterface::SUCCESS,
                              "load_new_config");
        NS_TEST_ASSERT_MSG_EQ(core->swap_configs(), bm::RuntimeInterface::SUCCESS, "swap_configs");
        NS_TEST_EXPECT_MSG_EQ(core->GetRankField(),
                              "scalars.other_meta_t.rank",
                              "The new program's rank field");
        SendBurst(net);
        Simulator::Stop(MilliSeconds(5));
        Simulator::Run();
        std::vector<uint32_t> reversed;
        for (uint32_t r : BURST_RANKS)
        {
            reversed.push_back(15 - r);
        }
        std::vector<uint32_t> rest;
        for (uint32_t k = 1; k < BURST_RANKS.size(); k++)
        {
            rest.push_back(k);
        }
        std::vector<uint32_t> expected = {0};
        for (uint32_t k : ByRank(rest, reversed))
        {
            expected.push_back(k);
        }
        NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(arrivals)), Str(expected), "Not by the new rank");
        Simulator::Destroy();
    }
};

/**
 * \ingroup p4sim-tests
 * The QueueScheduler Pifo of v1model switches
 */
static class P4PifoTestSuite : public TestSuite
{
  public:
    P4PifoTestSuite()
        : TestSuite("p4-pifo", TestSuite::Type::UNIT)
    {
        AddTestCase(new PifoOrderTestCase(0), P4SIM_TEST_QUICK);
        AddTestCase(new PifoOrderTestCase(1), P4SIM_TEST_QUICK);
        AddTestCase(new PifoDropTestCase(false), P4SIM_TEST_QUICK);
        AddTestCase(new PifoDropTestCase(true), P4SIM_TEST_QUICK);
        AddTestCase(new PifoEquivalenceTestCase(true, false), P4SIM_TEST_QUICK);
        AddTestCase(new PifoEquivalenceTestCase(true, true), P4SIM_TEST_QUICK);
        AddTestCase(new PifoEquivalenceTestCase(false, false), P4SIM_TEST_QUICK);
        AddTestCase(new PifoRankFieldTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoQueueCommandsTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoSwapTestCase(), P4SIM_TEST_QUICK);
    }
} g_p4PifoTestSuite;
