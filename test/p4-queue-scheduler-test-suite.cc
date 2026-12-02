/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/*
 * The queue schedulers of v1model and PSA switches (P4QueueScheduler, the
 * attribute QueueScheduler). Host 0 sends into port 0 at 10 Gbps; port 1 links
 * to the receiver at 100 Mbps, so the frames queue up.
 * - Strict priority is the default, also by its name, and counts its drops.
 * - PSA: as in psa_switch with priority queues, a packet of priority 0 goes to
 *   the last queue, which set_queue_depth names.
 * - PifoQueues alone: order by rank, of equal ranks by arrival, drop policies.
 * - P4PifoScheduler (program p4src/pifo, which takes the rank from the
 *   EtherType, or gives every frame the same rank, or 7 - priority): the frames
 *   leave by rank, of equal ranks in their order of arrival; enq_qdepth and
 *   deq_qdepth count the packets of the PIFO; with a transfer buffer, the port
 *   takes the next packet as it has room. A full PIFO drops the packet with the
 *   largest rank (LargestRank), or the arriving one (Arriving).
 * - Equivalences: with one rank for all frames the PIFO is the FIFO of a
 *   priority queue, and with rank 7 - priority it is strict priority: the
 *   receiver gets the same frames at the same times.
 * - The rank field by its name (RankField), the commands that do not apply to
 *   PIFOs, and a program swap to a program with another rank field.
 * - A scheduler's input fields reach it, and its output fields reach the egress
 *   (program p4src/pifo/fields), in v1model and PSA.
 * - PifoTreeShape and PifoTree alone: the text of a tree, the order of a tree,
 *   the ranks that the levels give out, drops; random operations against a
 *   plain reference; a tree of one node is a PIFO with tail drop.
 * - P4PifoTreeScheduler (program p4src/pifo/tree, which takes the leaf and the
 *   ranks from a header of the frame and writes back what the egress saw): the
 *   order of the reference, enq_qdepth and deq_qdepth of the leaf,
 *   the ranks that the levels gave out, full trees and missing leaves; the tree
 *   "root" sends the same frames at the same times as P4PifoScheduler.
 * - Shaping (ShapingFields; program p4src/pifo/tree adds a delay per level):
 *   PifoTree with times by hand and against the reference; in the switch, held
 *   frames let others pass and leave at their time, also when the port has
 *   nothing else to send; a paced tree "root" spaces its frames; a shaped class
 *   with priority leaves at its times; shaping fields with no delays change
 *   nothing.
 * - Token buckets and limits (NodeRates, NodeLimits): PifoTree by hand and
 *   against a plain reference with buckets and limits; in the switch, frames
 *   leave at the rate of their bytes, a burst at once, limits drop and count,
 *   and the root's rate shapes the port.
 * - PSA (program p4src/pifo/fields_psa): P4PifoScheduler and a PIFO tree whose
 *   root has a rate send by rank, the tree at the rate of the frames' bytes.
 */

#include "ns3/core-module.h"
#include "ns3/eth-net-device.h"
#include "ns3/network-module.h"
#include "ns3/p4-core-psa.h"
#include "ns3/p4-core-v1model.h"
#include "ns3/p4-pifo-queue.h"
#include "ns3/p4-pifo-scheduler.h"
#include "ns3/p4-pifo-tree-scheduler.h"
#include "ns3/p4-pifo-tree.h"
#include "ns3/p4-queue-scheduler.h"
#include "ns3/p4-switch-core.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/test.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <random>
#include <sstream>
#include <tuple>
#include <vector>

using namespace ns3;

namespace
{

/// The PIFO scheduler, with each drop policy
const std::string PIFO = "ns3::P4PifoScheduler";
const std::string PIFO_ARRIVING = "ns3::P4PifoScheduler[DropPolicy=Arriving]";

/// A frame that reached the receiver
struct Arrival
{
    Time time;         ///< when it arrived
    uint16_t protocol; ///< its EtherType
    uint32_t size;     ///< its size with the Ethernet header
    uint32_t enqDepth; ///< enq_qdepth, from its source address (program pifo)
    uint32_t deqDepth; ///< deq_qdepth, from its source address (program pifo)
    uint64_t source;   ///< its source address
    /// The first 12 bytes after the Ethernet header (program tree: its header)
    std::array<uint8_t, 12> payload;

    /// \param o another arrival
    /// \return the same time, frame and queue depths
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
    std::array<uint8_t, 12> payload{};
    Ptr<Packet> copy = frame->Copy();
    copy->RemoveHeader(eth);
    copy->CopyData(payload.data(), payload.size());
    // Program pifo: 5w0 ++ enq_qdepth (19 bits) ++ 5w0 ++ deq_qdepth (19 bits)
    arrivals->push_back({Simulator::Now(),
                         eth.GetLengthType(),
                         frame->GetSize(),
                         static_cast<uint32_t>((src >> 24) & 0x7FFFF),
                         static_cast<uint32_t>(src & 0x7FFFF),
                         src,
                         payload});
}

/// The settings of a network
struct Options
{
    std::string scheduler;                         ///< QueueScheduler; empty: the default
    std::string program{"pifo/pifo_v1model.json"}; ///< the BMv2 JSON, in test/p4src
    uint32_t arch{P4SWITCH_ARCH_V1MODEL};          ///< P4SwitchArch
    uint32_t queueSize{128};                       ///< QueueBufferSize
    uint32_t transferBuffer{0};                    ///< TransferBufferSize
    bool enableSwap{false};                        ///< EnableSwap
    uint8_t rankMode{0};                           ///< program pifo: register MyIngress.rank_mode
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
    net.sw->SetAttribute("P4SwitchArch", UintegerValue(o.arch));
    net.sw->SetAttribute("JsonPath",
                         StringValue(std::string(NS_TEST_SOURCEDIR) + "/p4src/" + o.program));
    net.sw->SetAttribute("FlowTablePath", StringValue(""));
    net.sw->SetAttribute("QueueBufferSize", UintegerValue(o.queueSize));
    if (!o.scheduler.empty())
    {
        net.sw->SetAttribute("QueueScheduler", StringValue(o.scheduler));
    }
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
    if (o.program == "pifo/pifo_v1model.json")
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

/// Sends a burst at 1 us, frame k with 200 + k bytes and rank \p ranks[k] (priority
/// 0): the sender puts it on its 10 Gbps link back to back, so frames 1 to n - 1
/// wait in the switch while frame 0 takes 17 us at 100 Mbps
void
SendBurst(const Network& net, const std::vector<uint32_t>& ranks = BURST_RANKS)
{
    for (uint32_t k = 0; k < ranks.size(); k++)
    {
        Simulator::Schedule(MicroSeconds(1),
                            &SendFrame,
                            net.sender,
                            net.receiver->GetAddress(),
                            200 + k,
                            Protocol(ranks[k], 0));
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

/// "a|b|c" (an empty name stays empty: "a||c")
std::string
Join(const std::vector<std::string>& names)
{
    std::string s;
    for (size_t i = 0; i < names.size(); i++)
    {
        s += (i ? "|" : "") + names[i];
    }
    return s;
}

/// A pseudo-random sequence for the equivalence cases (the same in every run)
class Lcg
{
  public:
    /// \param n the bound
    /// \return the next number in [0, n)
    uint32_t Next(uint32_t n)
    {
        m_state = m_state * 6364136223846793005ULL + 1442695040888963407ULL;
        return static_cast<uint32_t>((m_state >> 33) % n);
    }

  private:
    uint64_t m_state{12345}; ///< the state
};

/**
 * A PIFO scheduler with more fields, for program fields: input fields a (its
 * rank), one without a name, and wide by its full name; output fields out0,
 * one without a name, and out1. It records the input fields, the clock and the
 * length of each packet; the n-th packet that it dequeues gets
 * out0 = 0x10000 + n (cut to 16 bits: n) and out1 = 0xABCD0000 + deq_qdepth.
 */
class FieldsTestScheduler : public P4PifoScheduler
{
  public:
    /**
     * \brief Get the type ID.
     * \return the object TypeId
     */
    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("ns3::P4FieldsTestScheduler")
                                .SetParent<P4PifoScheduler>()
                                .SetGroupName("P4sim")
                                .AddConstructor<FieldsTestScheduler>();
        return tid;
    }

    std::vector<P4SchedulerField> GetInputFields() const override
    {
        return {{"A", "a"}, {"None", ""}, {"Wide", "metadata_t.wide"}};
    }

    std::vector<P4SchedulerField> GetOutputFields() const override
    {
        return {{"Out0", "out0"}, {"None", ""}, {"Out1", "out1"}};
    }

    bool Enqueue(uint32_t port,
                 const P4QueueMetadata& meta,
                 PacketPtr& packet,
                 PacketPtr* pushedOut) override
    {
        m_inputs.push_back(meta.fields);
        m_timestamps.push_back(meta.timestamp);
        m_enqueueTimes.push_back(Simulator::Now());
        m_bytes.push_back(meta.bytes);
        return P4PifoScheduler::Enqueue(port, meta, packet, pushedOut);
    }

    bool Dequeue(uint32_t port, PacketPtr* packet, P4DequeueInfo* info) override
    {
        for (uint64_t v : info->fields)
        {
            m_dirtyInfo |= v != 0;
        }
        if (!P4PifoScheduler::Dequeue(port, packet, info))
        {
            return false;
        }
        m_dequeued++;
        info->fields[0] = 0x10000 + m_dequeued;
        info->fields[1] = 77; // no field: not written
        info->fields[2] = 0xABCD0000 + info->depth;
        return true;
    }

    /// The input fields of each packet, in their order of arrival
    std::vector<std::array<uint64_t, P4QueueMetadata::MAX_FIELDS>> m_inputs;
    std::vector<uint64_t> m_timestamps; ///< P4QueueMetadata::timestamp of each packet
    std::vector<Time> m_enqueueTimes;   ///< when each packet entered the queues
    std::vector<uint32_t> m_bytes;      ///< P4QueueMetadata::bytes of each packet
    uint64_t m_dequeued{0};             ///< the packets dequeued
    bool m_dirtyInfo{false};            ///< Dequeue() got an info with a value that was not 0
};

NS_OBJECT_ENSURE_REGISTERED(FieldsTestScheduler);

/// The ranks of a PIFO tree, by level
using TreeRanks = PifoTree<int>::Ranks;
/// The shaping times of a PIFO tree, by level
using TreeTimes = PifoTree<int>::Times;

/// A PIFO tree done the plain way, the reference of the tree tests: each node a
/// list, the smallest (rank, arrival) found by a linear search. With shaping,
/// every element is in its node from the push on, with the time from which it
/// counts: the latest time from its leaf's level up to its own.
class NaiveTree
{
  public:
    /// \param shape the shape
    /// \param capacity the items it holds at most
    NaiveTree(const PifoTreeShape& shape, size_t capacity)
        : m_shape(shape),
          m_nodes(shape.GetNodes()),
          m_capacity(capacity)
    {
    }

    /// \param leaf the leaf
    /// \param ranks the ranks by level
    /// \param item the item
    /// \param times the shaping times by level
    /// \param now the time
    /// \return false if full or the leaf does not exist
    bool Push(uint32_t leaf,
              const TreeRanks& ranks,
              int item,
              const TreeTimes& times = {},
              uint64_t now = 0)
    {
        if (leaf >= m_shape.GetLeaves() || m_size >= m_capacity)
        {
            return false;
        }
        uint64_t arrival = m_arrivals++;
        auto node = static_cast<int>(m_shape.GetLeafNode(leaf));
        uint64_t entry = std::max(now, times[m_shape.GetNode(node).depth]);
        m_nodes[node].push_back({ranks[m_shape.GetNode(node).depth], arrival, -1, item, entry});
        for (int p = m_shape.GetNode(node).parent; p >= 0; node = p, p = m_shape.GetNode(p).parent)
        {
            entry = std::max(entry, times[m_shape.GetNode(p).depth]);
            m_nodes[p].push_back({ranks[m_shape.GetNode(p).depth], arrival, node, 0, entry});
        }
        m_size++;
        return true;
    }

    /// \param item gets the item
    /// \param leaf gets its leaf
    /// \param popped gets the rank that each level on the path gave out
    /// \param now the time
    /// \return false if empty, or all wait
    bool Pop(int* item, uint32_t* leaf, TreeRanks* popped, uint64_t now = 0)
    {
        int node = 0;
        while (true)
        {
            std::vector<Element>& v = m_nodes[node];
            size_t best = v.size();
            for (size_t i = 0; i < v.size(); i++)
            {
                if (v[i].entry <= now &&
                    (best == v.size() ||
                     std::tie(v[i].rank, v[i].arrival) < std::tie(v[best].rank, v[best].arrival)))
                {
                    best = i;
                }
            }
            if (best == v.size())
            {
                NS_ABORT_MSG_IF(node != 0, "NaiveTree: a reference to a node without elements");
                return false;
            }
            Element e = v[best];
            v.erase(v.begin() + static_cast<std::ptrdiff_t>(best));
            (*popped)[m_shape.GetNode(node).depth] = e.rank;
            if (e.child < 0)
            {
                *item = e.item;
                *leaf = static_cast<uint32_t>(m_shape.GetNode(node).leaf);
                m_size--;
                return true;
            }
            node = e.child;
        }
    }

    /// \param leaf a leaf
    /// \return the items in it, the waiting ones too
    size_t LeafSize(uint32_t leaf) const
    {
        return m_nodes[m_shape.GetLeafNode(leaf)].size();
    }

    /// \param now the time
    /// \return when Pop() can give out an item: now, the time the root's first
    ///         element counts, or PifoTree's NEVER if empty
    uint64_t NextDequeueTime(uint64_t now) const
    {
        uint64_t next = PifoTree<int>::NEVER;
        for (const Element& e : m_nodes[0])
        {
            next = std::min(next, std::max(e.entry, now));
        }
        return next;
    }

  private:
    /// An element of a node: an item (leaf) or a reference to a child
    struct Element
    {
        uint64_t rank;    ///< its rank
        uint64_t arrival; ///< the place in the order of arrival
        int child;        ///< the child it names; -1 for an item
        int item;         ///< the item
        uint64_t entry;   ///< from when it counts (shaping)
    };

    PifoTreeShape m_shape;                     ///< the shape
    std::vector<std::vector<Element>> m_nodes; ///< by node
    size_t m_capacity;                         ///< items at most
    size_t m_size{0};                          ///< items in the tree
    uint64_t m_arrivals{0};                    ///< items pushed so far
};

/// Bits per byte x nanoseconds per second
const uint64_t BYTE_NS = 8000000000;

/**
 * The reference of the token buckets and limits: a PIFO tree done the plain
 * way, each node a list of the elements that have entered it, and a list of the
 * elements on their way up, of which the one with the smallest (time, arrival)
 * is found by a linear search and goes on: it waits for its level's time, then
 * for the bucket of the node below (GCRA in the form of a debt: the bits that
 * the bucket still lacks to be full), then enters, and so on up. The items of a
 * subtree are counted from the leaves, not kept.
 */
class NaiveShapedTree
{
  public:
    /// \param shape the shape
    /// \param capacity the items it holds at most
    NaiveShapedTree(const PifoTreeShape& shape, size_t capacity)
        : m_shape(shape),
          m_nodes(shape.GetNodes()),
          m_info(shape.GetNodes()),
          m_capacity(capacity)
    {
    }

    /// \param node a node
    /// \param rate bit/s
    /// \param burst bytes
    void SetRate(uint32_t node, uint64_t rate, uint64_t burst)
    {
        m_info[node].rate = rate;
        m_info[node].burst = burst;
    }

    /// \param node a node
    /// \param items the most items in its subtree
    void SetLimit(uint32_t node, size_t items)
    {
        m_info[node].limit = items;
    }

    /// \param leaf the leaf
    /// \param ranks the ranks by level
    /// \param item the item
    /// \param times the shaping times by level
    /// \param now the time
    /// \param bytes the item's size
    /// \return false if dropped or the leaf does not exist
    bool Push(uint32_t leaf,
              const TreeRanks& ranks,
              int item,
              const TreeTimes& times,
              uint64_t now,
              uint64_t bytes)
    {
        if (leaf >= m_shape.GetLeaves())
        {
            return false;
        }
        Run(now);
        auto node = static_cast<int>(m_shape.GetLeafNode(leaf));
        for (int n = node; n >= 0; n = m_shape.GetNode(n).parent)
        {
            if (Items(n) >= m_info[n].limit)
            {
                m_info[n].drops++;
                m_drops++;
                return false;
            }
        }
        if (Items(0) >= m_capacity)
        {
            m_drops++;
            return false;
        }
        Element e{m_arrivals++, node, -1, false, ranks, times, bytes, item, now};
        uint64_t time = times[m_shape.GetNode(node).depth];
        if (time > now)
        {
            e.time = time;
            m_way.push_back(e);
        }
        else
        {
            Up(e, now);
        }
        return true;
    }

    /// \param item gets the item
    /// \param leaf gets its leaf
    /// \param popped gets the rank that each level gave out
    /// \param now the time
    /// \return false if nothing may leave
    bool Pop(int* item, uint32_t* leaf, TreeRanks* popped, uint64_t now)
    {
        Run(now);
        if (m_nodes[0].empty() || (m_info[0].rate > 0 && RootTime(now) > now))
        {
            return false;
        }
        if (m_info[0].rate > 0)
        {
            Bucket(0, now, Head().bytes);
        }
        int node = 0;
        while (true)
        {
            std::vector<Element>& v = m_nodes[node];
            auto best =
                std::min_element(v.begin(), v.end(), [&](const Element& a, const Element& b) {
                    return std::tie(a.ranks[Depth(node)], a.arrival) <
                           std::tie(b.ranks[Depth(node)], b.arrival);
                });
            NS_ABORT_MSG_IF(best == v.end(), "NaiveShapedTree: a reference to an empty node");
            Element e = *best;
            v.erase(best);
            (*popped)[Depth(node)] = e.ranks[Depth(node)];
            if (m_shape.GetNode(node).leaf >= 0)
            {
                *item = e.item;
                *leaf = static_cast<uint32_t>(m_shape.GetNode(node).leaf);
                return true;
            }
            node = e.child;
        }
    }

    /// \param now the time
    /// \return now if an item may leave, else the earliest time at which the
    ///         root may: its bucket's time, or that of an element on its way
    ///         up with the times of the levels above, and with a burst at the
    ///         root the next time an element moves; PifoTree's NEVER if empty
    uint64_t NextDequeueTime(uint64_t now)
    {
        Run(now);
        uint64_t next = PifoTree<int>::NEVER;
        for (const Element& e : m_way)
        {
            uint64_t bound = e.time;
            for (uint32_t d = 0; d < Depth(e.node); d++)
            {
                bound = std::max(bound, e.times[d]);
            }
            next = std::min(next, bound);
        }
        if (!m_nodes[0].empty())
        {
            next = std::min(next, m_info[0].rate > 0 ? RootTime(now) : now);
            // With a burst, the root's time depends on the next item, which an
            // element on its way may change without reaching the root
            for (const Element& e : m_way)
            {
                next = m_info[0].rate > 0 && m_info[0].burst > 0 ? std::min(next, e.time) : next;
            }
        }
        return next;
    }

    /// \param leaf a leaf
    /// \return the items in it, the waiting ones too
    size_t LeafSize(uint32_t leaf) const
    {
        return Items(static_cast<int>(m_shape.GetLeafNode(leaf)));
    }

    /// \return the drops: limits and the full tree
    uint64_t GetDrops() const
    {
        return m_drops;
    }

    /// \param node a node
    /// \return the drops for its limit
    uint64_t GetLimitDrops(uint32_t node) const
    {
        return m_info[node].drops;
    }

  private:
    /// An element in a node, or on its way up
    struct Element
    {
        uint64_t arrival; ///< the place in the order of arrival
        int node;         ///< the node it is in, or enters
        int child;        ///< the child it names; -1 for an item
        bool bucket;      ///< on its way: it has yet to pass the bucket of child
        TreeRanks ranks;  ///< the item's ranks
        TreeTimes times;  ///< the item's times
        uint64_t bytes;   ///< the item's size
        int item;         ///< the item
        uint64_t time;    ///< on its way: when it goes on
    };

    /// A node's limit and bucket
    struct Info
    {
        size_t limit{SIZE_MAX}; ///< items at most
        uint64_t drops{0};      ///< dropped for the limit
        uint64_t rate{0};       ///< bit/s
        uint64_t burst{0};      ///< bytes
        __uint128_t full{0};    ///< ns x rate: when the bucket is full again
    };

    /// \param node a node
    /// \return its depth
    uint32_t Depth(int node) const
    {
        return m_shape.GetNode(static_cast<uint32_t>(node)).depth;
    }

    /// \param node a node
    /// \return the items in its subtree: in the leaves and on their way into them
    size_t Items(int node) const
    {
        size_t items = 0;
        for (uint32_t leaf = 0; leaf < m_shape.GetLeaves(); leaf++)
        {
            auto n = static_cast<int>(m_shape.GetLeafNode(leaf));
            int l = n;
            while (n >= 0 && n != node)
            {
                n = m_shape.GetNode(n).parent;
            }
            if (n == node)
            {
                items += m_nodes[l].size();
                for (const Element& e : m_way)
                {
                    items += e.node == l ? 1 : 0;
                }
            }
        }
        return items;
    }

    /// \param node a node with a bucket
    /// \param at when an element reaches it
    /// \param bytes its item's size
    /// \return when it passes; the bucket takes the bytes
    uint64_t Bucket(int node, uint64_t at, uint64_t bytes)
    {
        Info& b = m_info[node];
        __uint128_t now = static_cast<__uint128_t>(at) * b.rate;
        __uint128_t debt = b.full > now ? b.full - now : 0;
        __uint128_t need = debt + static_cast<__uint128_t>(bytes) * BYTE_NS;
        __uint128_t room = static_cast<__uint128_t>(std::max(b.burst, bytes)) * BYTE_NS;
        uint64_t wait =
            need > room ? static_cast<uint64_t>((need - room + b.rate - 1) / b.rate) : 0;
        b.full = std::max(b.full, now) + static_cast<__uint128_t>(bytes) * BYTE_NS;
        return at + wait;
    }

    /// \return the item that the root gives out next; the root is not empty
    const Element& Head() const
    {
        int node = 0;
        while (true)
        {
            const std::vector<Element>& v = m_nodes[node];
            auto best =
                std::min_element(v.begin(), v.end(), [&](const Element& a, const Element& b) {
                    return std::tie(a.ranks[Depth(node)], a.arrival) <
                           std::tie(b.ranks[Depth(node)], b.arrival);
                });
            if (best->child < 0)
            {
                return *best;
            }
            node = best->child;
        }
    }

    /// \param now the time
    /// \return when the root's bucket lets its next item out
    uint64_t RootTime(uint64_t now)
    {
        Info saved = m_info[0];
        uint64_t time = Bucket(0, now, Head().bytes);
        m_info[0] = saved;
        return time;
    }

    /// Element \p e enters its node at \p now, and the levels above follow
    void Up(Element e, uint64_t now)
    {
        while (true)
        {
            m_nodes[e.node].push_back(e);
            int parent = m_shape.GetNode(e.node).parent;
            if (parent < 0)
            {
                return;
            }
            e.child = e.node;
            e.node = parent;
            uint64_t time = e.times[Depth(parent)];
            e.bucket = m_info[e.child].rate > 0;
            if (time > now)
            {
                e.time = time;
                m_way.push_back(e);
                return;
            }
            if (e.bucket)
            {
                e.bucket = false;
                uint64_t pass = Bucket(e.child, now, e.bytes);
                if (pass > now)
                {
                    e.time = pass;
                    m_way.push_back(e);
                    return;
                }
            }
        }
    }

    /// Move the elements on their way whose time is not after \p now
    void Run(uint64_t now)
    {
        while (true)
        {
            auto next = m_way.end();
            for (auto it = m_way.begin(); it != m_way.end(); ++it)
            {
                if (it->time <= now &&
                    (next == m_way.end() ||
                     std::tie(it->time, it->arrival) < std::tie(next->time, next->arrival)))
                {
                    next = it;
                }
            }
            if (next == m_way.end())
            {
                return;
            }
            Element e = *next;
            m_way.erase(next);
            if (e.bucket)
            {
                e.bucket = false;
                uint64_t pass = Bucket(e.child, e.time, e.bytes);
                if (pass > e.time)
                {
                    e.time = pass;
                    m_way.push_back(e);
                    continue;
                }
            }
            Up(e, e.time);
        }
    }

    PifoTreeShape m_shape;                     ///< the shape
    std::vector<std::vector<Element>> m_nodes; ///< the elements in each node
    std::vector<Info> m_info;                  ///< by node
    std::vector<Element> m_way;                ///< the elements on their way up
    size_t m_capacity;                         ///< items at most
    uint64_t m_drops{0};                       ///< drops
    uint64_t m_arrivals{0};                    ///< items pushed so far
};

/// \param text a tree that parses
/// \return its shape
PifoTreeShape
Shape(const std::string& text)
{
    PifoTreeShape shape;
    std::string error;
    NS_ABORT_MSG_IF(!PifoTreeShape::Parse(text, &shape, &error), text << ": " << error);
    return shape;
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
        NS_TEST_EXPECT_MSG_EQ(net.sw->GetV1ModelCore()->GetSchedulerInputFields().size(),
                              0,
                              "It reads no fields");
        NS_TEST_EXPECT_MSG_EQ(net.sw->GetV1ModelCore()->GetSchedulerOutputFields().size(),
                              0,
                              "It writes no fields");
        // 10 frames of priority 0: frame 0 leaves at once, 4 wait, 5 are dropped
        SendBurst(net, std::vector<uint32_t>(10, 0));
        Simulator::Stop(MilliSeconds(5));
        Simulator::Run();
        NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(arrivals)), "0 1 2 3 4 ", "Not frames 0 to 4");
        NS_TEST_EXPECT_MSG_EQ(scheduler->GetDrops(), 5, "The drops were not counted");
        Simulator::Destroy();
    }

    bool m_named; ///< QueueScheduler names the type
};

/**
 * \ingroup p4sim-tests
 * The queues of a PSA switch (the default scheduler, program fields_psa): as in
 * psa_switch with priority queues, a packet of priority 0 (a PSA program has no
 * priority field) goes to queue 7, the one served first, and set_queue_depth
 * (with a priority, as in the flow table file) names the queue. With
 * queue 7 of port 1 at 2 packets and the others at 8, a burst of 10 frames
 * leaves 3 (one at once, two waiting) and drops 7.
 */
class PsaQueuesTestCase : public TestCase
{
  public:
    PsaQueuesTestCase()
        : TestCase("PSA: priority 0 goes to queue 7, as in psa_switch with priority queues")
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.arch = P4SWITCH_ARCH_PSA;
        o.program = "pifo/fields_psa.json";
        o.queueSize = 8;
        Network net = BuildNetwork(o, &arrivals);
        auto psa = dynamic_cast<P4CorePsa*>(net.sw->GetCore());
        NS_TEST_ASSERT_MSG_NE(psa, nullptr, "Not a PSA switch");
        Ptr<P4QueueScheduler> scheduler = psa->GetQueueScheduler();
        NS_TEST_ASSERT_MSG_EQ(scheduler->GetInstanceTypeId().GetName(),
                              "ns3::P4StrictPriorityScheduler",
                              "Not the default scheduler");
        NS_TEST_EXPECT_MSG_EQ(psa->SetEgressPriorityQueueDepth(1, 7, 2), 0, "set_queue_depth");
        NS_TEST_EXPECT_MSG_EQ(psa->GetEgressPriorityQueueDepth(1, 7), 2, "Queue 7");
        NS_TEST_EXPECT_MSG_EQ(psa->GetEgressPriorityQueueDepth(1, 0), 8, "Queue 0");
        SendBurst(net, std::vector<uint32_t>(10, 0));
        Simulator::Stop(MilliSeconds(5));
        Simulator::Run();
        NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(arrivals)), "0 1 2 ", "Not frames 0 to 2");
        NS_TEST_EXPECT_MSG_EQ(scheduler->GetDrops(), 7, "The drops");
        Simulator::Destroy();
    }
};

/**
 * \ingroup p4sim-tests
 * PifoQueues alone, with numbers as items: the smallest rank first, of equal
 * ranks the first to come; a full PIFO drops the largest rank, of equal ranks
 * the last to come (LARGEST_RANK), or the arriving item (ARRIVING); capacity 0
 * drops all; capacities and drops per port.
 */
class PifoQueuesTestCase : public TestCase
{
  public:
    PifoQueuesTestCase()
        : TestCase("PifoQueues: order by rank and arrival, drop policies, capacities")
    {
    }

  private:
    /// Push \p item with \p rank to port 0; the result, and the pushed-out item or -1
    static std::pair<bool, int> Push(PifoQueues<int>& q, uint64_t rank, int item)
    {
        int out = -1;
        bool queued = q.Push(0, rank, item, &out);
        return {queued, out};
    }

    /// Everything that port 0 gives out, in order
    static std::vector<uint32_t> Drain(PifoQueues<int>& q)
    {
        std::vector<uint32_t> items;
        int item;
        while (q.Pop(0, &item))
        {
            items.push_back(item);
        }
        return items;
    }

    void DoRun() override
    {
        using Q = PifoQueues<int>;
        Q order(10, Q::DropPolicy::LARGEST_RANK);
        const uint64_t ranks[] = {4, 2, 4, 0, 2, 9};
        for (int i = 0; i < 6; i++)
        {
            Push(order, ranks[i], i);
        }
        NS_TEST_EXPECT_MSG_EQ(order.Size(0), 6, "Size");
        NS_TEST_EXPECT_MSG_EQ(Str(Drain(order)), "3 1 4 0 2 5 ", "Not by rank, then arrival");

        Q largest(3, Q::DropPolicy::LARGEST_RANK);
        Push(largest, 5, 0);
        Push(largest, 5, 1);
        Push(largest, 1, 2);
        auto r = Push(largest, 5, 3); // not smaller than the largest: dropped
        NS_TEST_EXPECT_MSG_EQ(r.first, false, "An equal rank pushed one out");
        r = Push(largest, 2, 4); // pushes out item 1, the later of the two 5s
        NS_TEST_EXPECT_MSG_EQ(r.first, true, "A smaller rank was dropped");
        NS_TEST_EXPECT_MSG_EQ(r.second, 1, "Not the last of the largest ranks");
        NS_TEST_EXPECT_MSG_EQ(Str(Drain(largest)), "2 4 0 ", "LARGEST_RANK");
        NS_TEST_EXPECT_MSG_EQ(largest.GetDrops(0), 2, "Drops of port 0");

        Q arriving(2, Q::DropPolicy::ARRIVING);
        Push(arriving, 5, 0);
        Push(arriving, 5, 1);
        r = Push(arriving, 0, 2);
        NS_TEST_EXPECT_MSG_EQ(r.first, false, "ARRIVING kept the arriving item");
        NS_TEST_EXPECT_MSG_EQ(r.second, -1, "ARRIVING pushed one out");
        NS_TEST_EXPECT_MSG_EQ(Str(Drain(arriving)), "0 1 ", "ARRIVING");

        Q sized(2, Q::DropPolicy::LARGEST_RANK);
        sized.SetCapacity(0, 0);
        NS_TEST_EXPECT_MSG_EQ(Push(sized, 0, 0).first, false, "Capacity 0 queued an item");
        int item = 7;
        NS_TEST_EXPECT_MSG_EQ(sized.Push(1, 0, item, nullptr), true, "Port 1 keeps 2");
        NS_TEST_EXPECT_MSG_EQ(sized.GetCapacity(0), 0, "Capacity of port 0");
        NS_TEST_EXPECT_MSG_EQ(sized.GetCapacity(1), 2, "Capacity of port 1");
        sized.SetCapacityForAll(5);
        NS_TEST_EXPECT_MSG_EQ(sized.GetCapacity(0), 5, "Capacity for all");
        NS_TEST_EXPECT_MSG_EQ(sized.GetTotalDrops(), 1, "Total drops");
    }
};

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
        : TestCase("PIFO: the frames leave by rank, of equal ranks in their order" +
                   std::string(transferBuffer ? ", with a transfer buffer of one frame" : "")),
          m_transferBuffer(transferBuffer)
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = PIFO;
        o.transferBuffer = m_transferBuffer;
        Network net = BuildNetwork(o, &arrivals);
        NS_TEST_ASSERT_MSG_EQ(Join(net.sw->GetV1ModelCore()->GetSchedulerInputFields()),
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
    /// \param arriving DropPolicy Arriving, else LargestRank
    explicit PifoDropTestCase(bool arriving)
        : TestCase(std::string("PIFO: a full PIFO drops ") +
                   (arriving ? "the arriving frame (Arriving)" : "the largest rank (LargestRank)")),
          m_arriving(arriving)
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = m_arriving ? PIFO_ARRIVING : PIFO;
        o.queueSize = 4;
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
        NS_TEST_EXPECT_MSG_EQ(net.sw->GetV1ModelCore()->GetQueueScheduler()->GetDrops(),
                              5,
                              "The drops were not counted");
        Simulator::Destroy();
    }

    bool m_arriving; ///< DropPolicy Arriving
};

/**
 * \ingroup p4sim-tests
 * The same frames through strict priority and through PIFOs give the same
 * arrivals: \p constantRank: all frames priority 0 and one rank, a FIFO, also
 * when it is full (a PIFO drops the arriving frame of the largest rank, as a
 * tail drop), with the same drops; else: random priorities and rank 7 -
 * priority, in queues large enough to drop nothing.
 */
class PifoEquivalenceTestCase : public TestCase
{
  public:
    /**
     * \param constantRank one rank for all frames (else 7 - priority)
     * \param arriving DropPolicy Arriving
     */
    PifoEquivalenceTestCase(bool constantRank, bool arriving)
        : TestCase(constantRank ? std::string("PIFO: one rank for all frames is the FIFO of a "
                                              "priority queue, when full too (") +
                                      (arriving ? "Arriving)" : "LargestRank)")
                                : "PIFO: rank 7 - priority is strict priority"),
          m_constantRank(constantRank),
          m_arriving(arriving)
    {
    }

  private:
    /// One run: the frames that arrived
    /// \param pifo PIFOs, else strict priority
    /// \param drops gets the frames that the queues dropped
    /// \return the frames that arrived
    std::vector<Arrival> Run(bool pifo, uint64_t* drops)
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = !pifo ? "" : (m_arriving ? PIFO_ARRIVING : PIFO);
        o.queueSize = m_constantRank ? 16 : 2000;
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
        *drops = net.sw->GetV1ModelCore()->GetQueueScheduler()->GetDrops();
        Simulator::Destroy();
        return arrivals;
    }

    void DoRun() override
    {
        uint64_t strictDrops = 0;
        uint64_t pifoDrops = 0;
        std::vector<Arrival> strict = Run(false, &strictDrops);
        std::vector<Arrival> pifo = Run(true, &pifoDrops);
        NS_TEST_EXPECT_MSG_GT(strict.size(), 100, "Too few frames arrived");
        if (m_constantRank)
        {
            NS_TEST_EXPECT_MSG_LT(strict.size(), 400, "The FIFO should have dropped frames");
            NS_TEST_EXPECT_MSG_EQ(strictDrops, 400 - strict.size(), "Strict priority's drops");
        }
        NS_TEST_EXPECT_MSG_EQ(pifoDrops, strictDrops, "Other drops");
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
    bool m_arriving;     ///< DropPolicy Arriving
};

/**
 * \ingroup p4sim-tests
 * The rank field by its name: "rank" and the full name find metadata_t.rank,
 * and the program that the swap case loads has other_meta_t.rank; a missing
 * name lists the metadata fields, several matches and more than 64 bits are
 * errors. In a PSA program (fields_psa) the copies of the standard metadata
 * that p4c puts next to the user metadata are no metadata fields.
 */
class PifoRankFieldTestCase : public TestCase
{
  public:
    PifoRankFieldTestCase()
        : TestCase("PIFO: RankField finds the field by its name, or says why not")
    {
    }

  private:
    /// \param path a file
    /// \return its content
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
        auto find = [](const std::string& config, const std::string& name, std::string* field) {
            return P4CoreV1model::FindMetadataField(config, name, "RankField", field);
        };
        std::string field;
        NS_TEST_EXPECT_MSG_EQ(find(pifo, "rank", &field), "", "rank");
        NS_TEST_EXPECT_MSG_EQ(field, "scalars.metadata_t.rank", "rank");
        field.clear();
        NS_TEST_EXPECT_MSG_EQ(find(pifo, "metadata_t.rank", &field), "", "The full name");
        NS_TEST_EXPECT_MSG_EQ(field, "scalars.metadata_t.rank", "The full name");
        NS_TEST_EXPECT_MSG_EQ(find(swap, "rank", &field), "", "Swap");
        NS_TEST_EXPECT_MSG_EQ(field, "scalars.other_meta_t.rank", "Swap");

        std::string error = find(pifo, "priority", &field);
        NS_TEST_EXPECT_MSG_NE(error.find("no metadata field \"priority\" for RankField"),
                              std::string::npos,
                              "A missing field, with the attribute: " << error);
        NS_TEST_EXPECT_MSG_NE(error.find("metadata_t.rank"),
                              std::string::npos,
                              "The message lists the metadata fields: " << error);

        auto program = [](const std::string& fields) {
            return "{\"headers\":[{\"name\":\"scalars\",\"header_type\":\"scalars_0\"}],"
                   "\"header_types\":[{\"name\":\"scalars_0\",\"fields\":[" +
                   fields + "]}]}";
        };
        error = find(program("[\"a_t.rank\",32,false],[\"b_t.rank\",32,false],[\"tmp_0\",8,false]"),
                     "rank",
                     &field);
        NS_TEST_EXPECT_MSG_NE(error.find("several metadata fields match RankField"),
                              std::string::npos,
                              "Two matches: " << error);
        error = find(program("[\"a_t.rank\",65,false]"), "rank", &field);
        NS_TEST_EXPECT_MSG_NE(error.find("a_t.rank (RankField) has 65 bits, at most 64"),
                              std::string::npos,
                              "65 bits: " << error);
        error = find(program("[\"tmp_0\",8,false]"), "tmp_0", &field);
        NS_TEST_EXPECT_MSG_NE(error.find("no metadata field"),
                              std::string::npos,
                              "A temporary is no metadata field: " << error);

        // PSA: p4c also puts copies of the standard metadata into scalars, which
        // nothing reads or writes; the user metadata is found, the copies are not
        std::string psa = Read(dir + "fields_psa.json");
        NS_TEST_ASSERT_MSG_EQ(psa.empty(), false, "Cannot read program fields_psa");
        const bool hasCopy =
            psa.find("psa_ingress_output_metadata_t.class_of_service") != std::string::npos;
        NS_TEST_EXPECT_MSG_EQ(hasCopy, true, "fields_psa has no copy of the standard metadata");
        NS_TEST_EXPECT_MSG_EQ(find(psa, "wide", &field), "", "PSA: wide");
        NS_TEST_EXPECT_MSG_EQ(field, "scalars.metadata_t.wide", "PSA: wide");
        for (const char* name :
             {"class_of_service", "psa_ingress_output_metadata_t.class_of_service"})
        {
            error = find(psa, name, &field);
            NS_TEST_EXPECT_MSG_NE(error.find("no metadata field"),
                                  std::string::npos,
                                  "PSA: a copy of the standard metadata, " << name << ": "
                                                                           << error);
            const size_t list = error.find("; its metadata fields: ");
            NS_TEST_ASSERT_MSG_NE(list, std::string::npos, "PSA: no list: " << error);
            NS_TEST_EXPECT_MSG_EQ(error.substr(list),
                                  "; its metadata fields: metadata_t.a, metadata_t.wide, "
                                  "metadata_t.out0, metadata_t.out1",
                                  "PSA: the message lists the user metadata only");
        }
    }
};

/**
 * \ingroup p4sim-tests
 * With PIFOs, set_queue_depth without a priority sets the capacity of a port's
 * PIFO or of all; with a priority, and set_queue_rate, do not apply and return
 * an error.
 */
class PifoQueueCommandsTestCase : public TestCase
{
  public:
    PifoQueueCommandsTestCase()
        : TestCase("PIFO: the queue commands")
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = PIFO;
        Network net = BuildNetwork(o, &arrivals);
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
        NS_TEST_EXPECT_MSG_EQ(core->SetEgressPriorityQueueRate(1, 0, 1000), 1, "With a priority");
        NS_TEST_EXPECT_MSG_EQ(core->GetEgressPriorityQueueRate(1, 0), 0, "No rate");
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
        : TestCase("PIFO: a program swap finds the rank field of the new program")
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = PIFO;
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
        NS_TEST_EXPECT_MSG_EQ(Join(core->GetSchedulerInputFields()),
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
 * A scheduler's fields (FieldsTestScheduler, program fields of v1model or PSA):
 * the switch finds them by name and by full name, skips those without a name,
 * gives the scheduler the values that the ingress wrote, 64 bits too, with the
 * switch's clock and the frame's length (P4QueueMetadata::timestamp, bytes), and
 * writes the values that Dequeue() gives into the output fields before the
 * egress control (in PSA after the egress parser, which writes out0 too), cut
 * to their width. The burst leaves by rank (input field a).
 */
class SchedulerFieldsTestCase : public TestCase
{
  public:
    /// \param psa a PSA switch with program fields_psa, else v1model
    explicit SchedulerFieldsTestCase(bool psa)
        : TestCase(std::string("a scheduler's input fields reach it, its output fields reach "
                               "the egress (") +
                   (psa ? "PSA" : "v1model") + ")"),
          m_psa(psa)
    {
    }

  private:
    void DoRun() override
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = "ns3::P4FieldsTestScheduler";
        o.program = m_psa ? "pifo/fields_psa.json" : "pifo/fields_v1model.json";
        o.arch = m_psa ? P4SWITCH_ARCH_PSA : P4SWITCH_ARCH_V1MODEL;
        Network net = BuildNetwork(o, &arrivals);
        P4SwitchCore* core = net.sw->GetCore();
        NS_TEST_ASSERT_MSG_EQ(Join(core->GetSchedulerInputFields()),
                              "scalars.metadata_t.a||scalars.metadata_t.wide",
                              "The input fields");
        NS_TEST_ASSERT_MSG_EQ(Join(core->GetSchedulerOutputFields()),
                              "scalars.metadata_t.out0||scalars.metadata_t.out1",
                              "The output fields");
        Ptr<FieldsTestScheduler> scheduler =
            DynamicCast<FieldsTestScheduler>(core->GetQueueScheduler());
        NS_TEST_ASSERT_MSG_EQ(!scheduler, false, "Not the test scheduler");
        SendBurst(net);
        Simulator::Stop(MilliSeconds(5));
        Simulator::Run();

        // The ingress wrote a = etherType[7:0] = rank << 4, and wide
        NS_TEST_ASSERT_MSG_EQ(scheduler->m_inputs.size(), BURST_RANKS.size(), "Frames queued");
        for (uint32_t k = 0; k < BURST_RANKS.size(); k++)
        {
            const auto& in = scheduler->m_inputs[k];
            uint64_t a = Protocol(BURST_RANKS[k], 0) & 0xFF;
            NS_TEST_EXPECT_MSG_EQ(in[0], a, "Field a of frame " << k);
            NS_TEST_EXPECT_MSG_EQ(in[1], 0, "The field without a name, frame " << k);
            NS_TEST_EXPECT_MSG_EQ(in[2], 0xFEDCBA9876543210ULL + a, "Field wide of frame " << k);
            // The switch started at 0: its clock is the simulation's, in ns
            uint64_t ns = scheduler->m_enqueueTimes[k].GetNanoSeconds();
            NS_TEST_EXPECT_MSG_EQ(scheduler->m_timestamps[k], ns, "The clock of frame " << k);
            NS_TEST_EXPECT_MSG_EQ(scheduler->m_bytes[k], 214 + k, "The length of frame " << k);
            for (size_t i = 3; i < P4QueueMetadata::MAX_FIELDS; i++)
            {
                NS_TEST_EXPECT_MSG_EQ(in[i], 0, "Field " << i << " of frame " << k);
            }
        }
        NS_TEST_EXPECT_MSG_EQ(scheduler->m_dirtyInfo, false, "P4DequeueInfo came with values");

        std::vector<uint32_t> rest;
        for (uint32_t k = 1; k < BURST_RANKS.size(); k++)
        {
            rest.push_back(k);
        }
        std::vector<uint32_t> expected = {0};
        for (uint32_t k : ByRank(rest, BURST_RANKS))
        {
            expected.push_back(k);
        }
        NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(arrivals)), Str(expected), "Not by rank");
        NS_TEST_ASSERT_MSG_EQ(arrivals.size(), BURST_RANKS.size(), "Frames arrived");
        for (size_t j = 0; j < arrivals.size(); j++)
        {
            // The egress wrote out0 ++ out1: out0 = j + 1 (0x10000 + j + 1 cut to 16
            // bits), out1 = 0xABCD0000 + deq_qdepth, where the j-th frame to leave
            // left 9 - j behind (frame 0: none)
            uint64_t out0 = arrivals[j].source >> 32;
            uint64_t out1 = arrivals[j].source & 0xFFFFFFFF;
            NS_TEST_EXPECT_MSG_EQ(out0, j + 1, "Field out0 of arrival " << j);
            NS_TEST_EXPECT_MSG_EQ(out1, 0xABCD0000 + (j == 0 ? 0 : 9 - j), "out1 of arrival " << j);
        }
        Simulator::Destroy();
    }

    bool m_psa; ///< a PSA switch
};

/**
 * \ingroup p4sim-tests
 * PifoTreeShape: the leaves in the order of the text, depths and levels, spaces,
 * the text without them; texts that are no tree, with the reason.
 */
class PifoTreeShapeTestCase : public TestCase
{
  public:
    PifoTreeShapeTestCase()
        : TestCase("PifoTreeShape: the text of a tree, or why it is none")
    {
    }

  private:
    void DoRun() override
    {
        PifoTreeShape s;
        std::string error;
        NS_TEST_ASSERT_MSG_EQ(PifoTreeShape::Parse("root", &s, &error), true, error);
        NS_TEST_EXPECT_MSG_EQ(s.GetNodes() + s.GetLeaves() + s.GetLevels(), 3, "One node");
        NS_TEST_ASSERT_MSG_EQ(PifoTreeShape::Parse(" root ( a ( f0 , f1 ) , b ) ", &s, &error),
                              true,
                              error);
        NS_TEST_EXPECT_MSG_EQ(s.GetNodes(), 5, "Nodes");
        NS_TEST_EXPECT_MSG_EQ(s.GetLeaves(), 3, "Leaves");
        NS_TEST_EXPECT_MSG_EQ(s.GetLevels(), 3, "Levels");
        NS_TEST_EXPECT_MSG_EQ(s.ToString(), "root(a(f0,f1),b)", "As text");
        NS_TEST_EXPECT_MSG_EQ(s.GetNode(s.GetLeafNode(0)).name, "f0", "Leaf 0");
        NS_TEST_EXPECT_MSG_EQ(s.GetNode(s.GetLeafNode(1)).name, "f1", "Leaf 1");
        NS_TEST_EXPECT_MSG_EQ(s.GetNode(s.GetLeafNode(2)).name, "b", "Leaf 2");
        NS_TEST_EXPECT_MSG_EQ(s.GetNode(s.GetLeafNode(2)).depth, 1, "The depth of b");
        NS_TEST_EXPECT_MSG_EQ(s.GetNode(s.GetLeafNode(1)).depth, 2, "The depth of f1");
        NS_TEST_EXPECT_MSG_EQ(s.GetNode(s.GetLeafNode(1)).parent, 1, "The parent of f1: a");
        bool fourLevels = PifoTreeShape::Parse("r(a(b(c)))", &s, &error) && s.GetLevels() == 4;
        NS_TEST_EXPECT_MSG_EQ(fourLevels, true, "Four levels");
        const std::pair<const char*, const char*> bad[] = {
            {"", "a node name expected at position 0"},
            {"root(", "a node name expected at position 5"},
            {"root()", "a node name expected at position 5"},
            {"root(a,,b)", "a node name expected at position 7"},
            {"root(a)x", "unexpected 'x' at position 7"},
            {"(a)", "a node name expected at position 0"},
            {"root(a,a)", "node name 'a' appears twice"},
            {"r(a(b(c(d))))", "node 'd' is deeper than 4 levels allow"},
            {"root(a b)", "')' expected at position 7"},
            {"ro-ot", "unexpected '-' at position 2"},
        };
        for (const auto& [text, reason] : bad)
        {
            error.clear();
            NS_TEST_EXPECT_MSG_EQ(PifoTreeShape::Parse(text, &s, &error), false, text);
            NS_TEST_EXPECT_MSG_EQ(error, reason, "Why \"" << text << "\" is no tree");
        }
    }
};

/**
 * \ingroup p4sim-tests
 * PifoTree alone, with numbers as items: a level above the leaf gives out a rank
 * of another item; the order of a two-class tree; a full tree drops the
 * arriving item; a missing leaf is refused without a drop count; a tree of one
 * node is a PIFO with tail drop (PifoQueues, ARRIVING).
 */
class PifoTreeTestCase : public TestCase
{
  public:
    PifoTreeTestCase()
        : TestCase("PifoTree: order, the ranks the levels give out, drops, one node is a PIFO")
    {
    }

  private:
    void DoRun() override
    {
        int item = 0;
        uint32_t leaf = 0;
        TreeRanks popped{};

        // Root(A(x,y)): p1 (leaf x) with ranks 10, 5 and p2 (leaf y) with 12, 1. The
        // root gives out its smallest reference, p1's 10, which names A; A gives out
        // p2's 1, so p2 leaves, with the root's rank of p1
        PifoTree<int> t(Shape("root(A(x,y))"), 10);
        int p1 = 1;
        int p2 = 2;
        NS_TEST_ASSERT_MSG_EQ(t.Push(0, TreeRanks{10, 5, 0}, p1), true, "Push p1");
        NS_TEST_ASSERT_MSG_EQ(t.Push(1, TreeRanks{12, 1, 7}, p2), true, "Push p2");
        NS_TEST_ASSERT_MSG_EQ(t.Pop(&item, &leaf, &popped), true, "Pop");
        NS_TEST_EXPECT_MSG_EQ(item, 2, "p2 leaves first");
        NS_TEST_EXPECT_MSG_EQ(leaf, 1, "From leaf y");
        NS_TEST_EXPECT_MSG_EQ(popped[0], 10, "The root gave out p1's rank");
        NS_TEST_EXPECT_MSG_EQ(popped[1], 1, "A gave out p2's rank");
        NS_TEST_EXPECT_MSG_EQ(popped[2], 7, "Leaf y gave out p2's rank");

        // Two classes: the root alternates them by its ranks, each class sends by
        // its own ranks
        PifoTree<int> hpfq(Shape("root(A,B)"), 100);
        for (int i = 0; i < 4; i++)
        {
            int a = 10 + i;
            hpfq.Push(0, TreeRanks{uint64_t(2 * i), uint64_t(3 - i)}, a);
        }
        for (int i = 0; i < 2; i++)
        {
            int b = 20 + i;
            hpfq.Push(1, TreeRanks{uint64_t(2 * i + 1), uint64_t(i)}, b);
        }
        std::vector<uint32_t> order;
        while (hpfq.Pop(&item, &leaf, &popped))
        {
            order.push_back(item);
        }
        NS_TEST_EXPECT_MSG_EQ(Str(order), "13 20 12 21 11 10 ", "The order of two classes");

        // Capacity 2: the arriving item is dropped; a missing leaf is no drop
        PifoTree<int> full(Shape("root(A,B)"), 2);
        int x = 1;
        int y = 2;
        int z = 3;
        bool filled = full.Push(0, TreeRanks{5, 5}, x) && full.Push(1, TreeRanks{9, 9}, y);
        NS_TEST_EXPECT_MSG_EQ(filled, true, "Fill");
        NS_TEST_EXPECT_MSG_EQ(full.Push(0, TreeRanks{0, 0}, z), false, "Full");
        NS_TEST_EXPECT_MSG_EQ(full.GetDrops(), 1, "The drop is counted");
        NS_TEST_EXPECT_MSG_EQ(full.Push(2, TreeRanks{0, 0}, z), false, "No leaf 2");
        NS_TEST_EXPECT_MSG_EQ(full.GetDrops(), 1, "Not counted as a drop");
        full.SetCapacity(3);
        NS_TEST_EXPECT_MSG_EQ(full.Push(0, TreeRanks{0, 0}, z), true, "Room again");
        NS_TEST_EXPECT_MSG_EQ(full.LeafSize(0), 2, "Leaf A");
        std::string why;
        NS_TEST_EXPECT_MSG_EQ(full.CheckInvariant(&why), true, why);

        // One node, against PifoQueues with tail drop
        PifoTree<int> one(Shape("root"), 16);
        PifoQueues<int> pifo(16, PifoQueues<int>::DropPolicy::ARRIVING);
        std::mt19937_64 rng(7);
        for (int op = 0; op < 20000; op++)
        {
            if (rng() % 2)
            {
                uint64_t rank = rng() % 50;
                int a = op;
                int b = op;
                int out = -1;
                bool pushed = one.Push(0, TreeRanks{rank}, a);
                NS_TEST_ASSERT_MSG_EQ(pushed, pifo.Push(3, rank, b, &out), "Push " << op);
            }
            else
            {
                int a = -1;
                int b = -1;
                uint64_t rank = 0;
                bool popped1 = one.Pop(&a, &leaf, &popped);
                NS_TEST_ASSERT_MSG_EQ(popped1, pifo.Pop(3, &b, &rank), "Pop " << op);
                NS_TEST_ASSERT_MSG_EQ(a, b, "Item of pop " << op);
                uint64_t treeRank = popped1 ? popped[0] : 0;
                NS_TEST_ASSERT_MSG_EQ(treeRank, (popped1 ? rank : 0), "Rank " << op);
            }
        }
        NS_TEST_EXPECT_MSG_EQ(one.GetDrops(), pifo.GetDrops(3), "Drops");
    }
};

/**
 * \ingroup p4sim-tests
 * PifoTree with shaping, by hand: a held class lets the other pass and comes at
 * its time; an element waits for the one below it; a reference names its
 * class, not an item, so a class reference that comes in lets out the class's
 * smallest item; in one node, items leave by time, then by rank, and waiting
 * items count in their leaf and against the capacity; times not after the
 * push hold nothing.
 */
class PifoTreeShapingTestCase : public TestCase
{
  public:
    PifoTreeShapingTestCase()
        : TestCase("PifoTree shaping: waiting elements, their time, the root's next time")
    {
    }

  private:
    void DoRun() override
    {
        int item = 0;
        uint32_t leaf = 0;
        TreeRanks popped{};
        std::string why;

        // root(A,B): A's item has the smaller rank, but A's reference in the root
        // waits until 100
        PifoTree<int> t(Shape("root(A,B)"), 10);
        int a = 1;
        int b = 2;
        NS_TEST_ASSERT_MSG_EQ(t.Push(0, TreeRanks{1, 0}, a, TreeTimes{100, 0}, 0), true, "Push a");
        NS_TEST_ASSERT_MSG_EQ(t.Push(1, TreeRanks{5, 0}, b, TreeTimes{}, 0), true, "Push b");
        NS_TEST_EXPECT_MSG_EQ(t.Waiting(), 1, "A's reference waits");
        NS_TEST_EXPECT_MSG_EQ(t.LeafSize(0), 1, "A holds its item");
        NS_TEST_EXPECT_MSG_EQ(t.CheckInvariant(&why), true, why);
        NS_TEST_EXPECT_MSG_EQ(t.NextDequeueTime(0), 0, "B may leave now");
        NS_TEST_ASSERT_MSG_EQ(t.Pop(&item, &leaf, &popped, 0), true, "Pop at 0");
        NS_TEST_EXPECT_MSG_EQ(item, 2, "B passes A");
        NS_TEST_EXPECT_MSG_EQ(t.Pop(&item, &leaf, &popped, 99), false, "Nothing before 100");
        NS_TEST_EXPECT_MSG_EQ(t.NextDequeueTime(50), 100, "The root's next time");
        NS_TEST_ASSERT_MSG_EQ(t.Pop(&item, &leaf, &popped, 100), true, "Pop at 100");
        NS_TEST_EXPECT_MSG_EQ(item, 1, "A at its time");
        NS_TEST_EXPECT_MSG_EQ(t.NextDequeueTime(100), PifoTree<int>::NEVER, "Empty");

        // root(A(x)): the leaf's time 50 is later than the root's 30, so the
        // references above wait until 50 too
        PifoTree<int> chain(Shape("root(A(x))"), 10);
        int c = 3;
        chain.Push(0, TreeRanks{0, 0, 0}, c, TreeTimes{30, 0, 50}, 10);
        NS_TEST_EXPECT_MSG_EQ(chain.Waiting(), 1, "The item waits; the levels above follow it");
        NS_TEST_EXPECT_MSG_EQ(chain.NextDequeueTime(10), 50, "Not before the leaf's time");
        NS_TEST_EXPECT_MSG_EQ(chain.Pop(&item, &leaf, &popped, 40), false, "Not at 40");
        NS_TEST_EXPECT_MSG_EQ(chain.CheckInvariant(&why), true, why);
        NS_TEST_EXPECT_MSG_EQ(chain.Pop(&item, &leaf, &popped, 50), true, "At 50");
        NS_TEST_EXPECT_MSG_EQ(chain.Waiting(), 0, "Nothing waits");

        // A reference names its class, not an item: p1 (rank 9) comes at once; p2
        // (rank 1) is in A at once, its root reference comes at 100. At 0 the
        // root's one reference lets out A's smallest item, p2; at 100 p1 follows
        PifoTree<int> refs(Shape("root(A,B)"), 10);
        int p1 = 1;
        int p2 = 2;
        refs.Push(0, TreeRanks{0, 9}, p1, TreeTimes{}, 0);
        refs.Push(0, TreeRanks{0, 1}, p2, TreeTimes{100, 0}, 0);
        NS_TEST_ASSERT_MSG_EQ(refs.Pop(&item, &leaf, &popped, 0), true, "Pop at 0");
        NS_TEST_EXPECT_MSG_EQ(item, 2, "A's smallest item");
        NS_TEST_EXPECT_MSG_EQ(refs.Pop(&item, &leaf, &popped, 0), false, "A's reference waits");
        NS_TEST_EXPECT_MSG_EQ(refs.CheckInvariant(&why), true, why);
        NS_TEST_ASSERT_MSG_EQ(refs.Pop(&item, &leaf, &popped, 100), true, "Pop at 100");
        NS_TEST_EXPECT_MSG_EQ(item, 1, "Then p1");

        // Pacing in one node: by time, then by rank; the waiting items count in
        // the leaf and against the capacity
        PifoTree<int> paced(Shape("root"), 3);
        int x = 1;
        int y = 2;
        int z = 3;
        int w = 4;
        paced.Push(0, TreeRanks{7}, x, TreeTimes{20}, 0);
        paced.Push(0, TreeRanks{3}, y, TreeTimes{20}, 0);
        paced.Push(0, TreeRanks{1}, z, TreeTimes{40}, 0);
        NS_TEST_EXPECT_MSG_EQ(paced.Push(0, TreeRanks{0}, w, TreeTimes{}, 0), false, "Full");
        NS_TEST_EXPECT_MSG_EQ(paced.LeafSize(0), 3, "The waiting items count in the leaf");
        std::vector<uint32_t> order;
        for (uint64_t time : {10, 20, 20, 30, 40})
        {
            if (paced.Pop(&item, &leaf, &popped, time))
            {
                order.push_back(item);
            }
        }
        NS_TEST_EXPECT_MSG_EQ(Str(order), "2 1 3 ", "By time, then by rank");

        // Times not after the push hold nothing
        PifoTree<int> early(Shape("root(A,B)"), 10);
        int q = 5;
        early.Push(1, TreeRanks{0, 0}, q, TreeTimes{60, 60}, 60);
        NS_TEST_EXPECT_MSG_EQ(early.Waiting(), 0, "Nothing waits");
    }
};

/**
 * \ingroup p4sim-tests
 * PifoTree against NaiveTree: random pushes (some to a missing leaf) and pops on
 * four shapes and random capacities, with many equal ranks in every other round:
 * the same items, leaves and ranks given out, and the invariant after each step.
 * With shaping, the time goes on by 0 to 3 per step and each level of a push
 * waits until a random time (or not, by chance); then also the same next
 * dequeue time.
 */
class PifoTreeRandomTestCase : public TestCase
{
  public:
    /// \param shaping with shaping times
    explicit PifoTreeRandomTestCase(bool shaping)
        : TestCase(std::string("PifoTree: random operations give what a plain reference gives") +
                   (shaping ? ", with shaping" : "")),
          m_shaping(shaping)
    {
    }

  private:
    void DoRun() override
    {
        std::mt19937_64 rng(m_shaping ? 43 : 42);
        for (const char* text :
             {"root", "root(a,b)", "root(a(f0,f1),b)", "r(x(a,b,c),y(d(e,f)),g)"})
        {
            PifoTreeShape shape = Shape(text);
            for (int round = 0; round < 10; round++)
            {
                size_t capacity = 1 + rng() % 40;
                PifoTree<int> tree(shape, capacity);
                NaiveTree naive(shape, capacity);
                uint64_t now = 0;
                for (int op = 0; op < 2000; op++)
                {
                    if (m_shaping)
                    {
                        now += rng() % 4;
                    }
                    if (rng() % 100 < 55)
                    {
                        auto leaf = static_cast<uint32_t>(rng() % (shape.GetLeaves() + 1));
                        TreeRanks ranks{};
                        for (uint64_t& r : ranks)
                        {
                            r = rng() % (round % 2 ? 5 : 1000);
                        }
                        TreeTimes times{};
                        for (uint64_t& t : times)
                        {
                            t = m_shaping && rng() % 2 ? now + rng() % 20 : 0;
                        }
                        int item = op;
                        bool pushed = tree.Push(leaf, ranks, item, times, now);
                        NS_TEST_ASSERT_MSG_EQ(pushed,
                                              naive.Push(leaf, ranks, op, times, now),
                                              text << ", round " << round << ", push " << op);
                    }
                    else
                    {
                        int a = -1;
                        int b = -1;
                        uint32_t leafA = 99;
                        uint32_t leafB = 99;
                        TreeRanks poppedA{};
                        TreeRanks poppedB{};
                        bool popped = tree.Pop(&a, &leafA, &poppedA, now);
                        NS_TEST_ASSERT_MSG_EQ(popped,
                                              naive.Pop(&b, &leafB, &poppedB, now),
                                              text << ", round " << round << ", pop " << op);
                        NS_TEST_ASSERT_MSG_EQ(a, b, text << ": the item of pop " << op);
                        NS_TEST_ASSERT_MSG_EQ(leafA, leafB, text << ": the leaf of pop " << op);
                        NS_TEST_ASSERT_MSG_EQ((poppedA == poppedB),
                                              true,
                                              text << ": the ranks of pop " << op);
                    }
                    if (m_shaping)
                    {
                        NS_TEST_ASSERT_MSG_EQ(tree.NextDequeueTime(now),
                                              naive.NextDequeueTime(now),
                                              text << ": the next dequeue time after " << op);
                    }
                    std::string why;
                    NS_TEST_ASSERT_MSG_EQ(tree.CheckInvariant(&why), true, text << ": " << why);
                }
            }
        }
    }

    bool m_shaping; ///< with shaping times
};

/// A frame of program tree: its leaf, its ranks and its delays by level
struct TreeFrame
{
    uint8_t leaf;                     ///< the leaf
    std::array<uint16_t, 3> ranks;    ///< rank0 to rank2
    std::array<uint32_t, 3> delays{}; ///< shaping: ns after the ingress, 0 for none
};

/// Host \p from sends a frame of program tree with \p size bytes of payload
void
SendTreeFrame(Ptr<SwitchedEthernetHostDevice> from, Address to, uint32_t size, TreeFrame frame)
{
    std::vector<uint8_t> bytes(size, 0);
    bytes[0] = frame.leaf;
    for (size_t i = 0; i < 3; i++)
    {
        bytes[1 + 2 * i] = frame.ranks[i] >> 8;
        bytes[2 + 2 * i] = frame.ranks[i] & 0xFF;
        for (size_t j = 0; j < 4; j++)
        {
            bytes[12 + 4 * i + j] = (frame.delays[i] >> (24 - 8 * j)) & 0xFF;
        }
    }
    from->Send(Create<Packet>(bytes.data(), bytes.size()), to, 0x88B5);
}

/// \param payload the header of program tree, as the egress wrote it
/// \param offset where a 16-bit field starts
/// \return its value
uint16_t
Field16(const std::array<uint8_t, 12>& payload, size_t offset)
{
    return static_cast<uint16_t>((payload[offset] << 8) | payload[offset + 1]);
}

/**
 * \ingroup p4sim-tests
 * P4PifoTreeScheduler with program tree, Tree root(a(a1,a2),b), RankFields by
 * default (rank0 to rank3, of which the tree uses three) and DequeueRankFields
 * deq_rank0 to deq_rank2. A burst of frames to the three leaves, with one to a
 * leaf that does not exist: each frame leaves in the order of NaiveTree, with
 * enq_qdepth and deq_qdepth of its leaf and the ranks that the levels gave out
 * (0 below its leaf); the missing leaf is dropped and counted.
 * With QueueBufferSize 4 the full tree drops the arriving frames. With
 * ShapingFields shape0 to shape2 and no delays, all is the same.
 */
class PifoTreeSchedulerTestCase : public TestCase
{
  public:
    /// \param queueSize QueueBufferSize
    /// \param shapingFields with ShapingFields (the frames have no delays)
    PifoTreeSchedulerTestCase(uint32_t queueSize, bool shapingFields)
        : TestCase("PIFO tree: order, queue depths and the ranks the levels gave out" +
                   std::string(queueSize < 10 ? ", full tree" : "") +
                   (shapingFields ? ", shaping fields without delays" : "")),
          m_queueSize(queueSize),
          m_shapingFields(shapingFields)
    {
    }

  private:
    void DoRun() override
    {
        // Leaves a1 = 0, a2 = 1, b = 2 (b at depth 1: its rank2 does not count)
        const std::vector<TreeFrame> frames = {
            {2, {0, 0, 0}},
            {0, {10, 5, 3}},
            {1, {12, 1, 7}},
            {2, {11, 4, 9}},
            {0, {20, 6, 1}},
            {1, {13, 2, 2}},
            {2, {30, 3, 0}},
            {0, {5, 9, 0}},
            {2, {11, 4, 0}},
            {1, {40, 0, 9}},
            {5, {0, 0, 0}},
            {0, {1, 1, 1}},
        };
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = "ns3::P4PifoTreeScheduler[Tree=root(a(a1,a2),b)|"
                      "DequeueRankFields=deq_rank0,deq_rank1,deq_rank2" +
                      std::string(m_shapingFields ? "|ShapingFields=shape0,shape1,shape2" : "") +
                      "]";
        o.program = "pifo/tree_v1model.json";
        o.queueSize = m_queueSize;
        Network net = BuildNetwork(o, &arrivals);
        P4CoreV1model* core = net.sw->GetV1ModelCore();
        NS_TEST_ASSERT_MSG_EQ(Join(core->GetSchedulerInputFields()),
                              "scalars.metadata_t.leaf|scalars.metadata_t.rank0|"
                              "scalars.metadata_t.rank1|scalars.metadata_t.rank2" +
                                  std::string(m_shapingFields ? "|scalars.metadata_t.shape0|"
                                                                "scalars.metadata_t.shape1|"
                                                                "scalars.metadata_t.shape2"
                                                              : ""),
                              "The input fields: the leaf and three levels");
        NS_TEST_ASSERT_MSG_EQ(Join(core->GetSchedulerOutputFields()),
                              "scalars.metadata_t.deq_rank0|scalars.metadata_t.deq_rank1|"
                              "scalars.metadata_t.deq_rank2",
                              "The output fields");
        for (uint32_t k = 0; k < frames.size(); k++)
        {
            Simulator::Schedule(MicroSeconds(1),
                                &SendTreeFrame,
                                net.sender,
                                net.receiver->GetAddress(),
                                200 + k,
                                frames[k]);
        }
        Simulator::Stop(MilliSeconds(5));
        Simulator::Run();

        // The reference: frame 0 leaves at once, the others wait while it is sent
        NaiveTree naive(Shape("root(a(a1,a2),b)"), m_queueSize);

        struct Expected
        {
            uint32_t k;
            uint32_t leaf;
            size_t enqDepth;
            size_t deqDepth;
            TreeRanks popped;
        };

        std::vector<Expected> expected;
        std::vector<size_t> enqDepth(frames.size());
        uint64_t drops = 0;
        for (uint32_t k = 0; k < frames.size(); k++)
        {
            TreeRanks ranks = {frames[k].ranks[0], frames[k].ranks[1], frames[k].ranks[2], 0};
            enqDepth[k] = frames[k].leaf < 3 ? naive.LeafSize(frames[k].leaf) : 0;
            drops += naive.Push(frames[k].leaf, ranks, static_cast<int>(k)) ? 0 : 1;
            while (k == 0 || k + 1 == frames.size())
            {
                Expected e{};
                int item = 0;
                if (!naive.Pop(&item, &e.leaf, &e.popped))
                {
                    break;
                }
                e.k = static_cast<uint32_t>(item);
                e.enqDepth = enqDepth[e.k];
                e.deqDepth = naive.LeafSize(e.leaf);
                expected.push_back(e);
            }
        }
        NS_TEST_EXPECT_MSG_EQ(core->GetQueueScheduler()->GetDrops(), drops, "Drops");
        Ptr<P4PifoTreeScheduler> tree = DynamicCast<P4PifoTreeScheduler>(core->GetQueueScheduler());
        NS_TEST_ASSERT_MSG_EQ(!tree, false, "Not a P4PifoTreeScheduler");
        NS_TEST_EXPECT_MSG_EQ(tree->GetLeafDrops(), 1, "The frame to leaf 5");

        std::vector<uint32_t> want;
        for (const Expected& e : expected)
        {
            want.push_back(e.k);
        }
        NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(arrivals)), Str(want), "Not the reference's order");
        NS_TEST_ASSERT_MSG_EQ(arrivals.size(), expected.size(), "Frames arrived");
        for (size_t j = 0; j < arrivals.size(); j++)
        {
            const Expected& e = expected[j];
            const std::array<uint8_t, 12>& p = arrivals[j].payload;
            for (size_t level = 0; level < 3; level++)
            {
                NS_TEST_EXPECT_MSG_EQ(Field16(p, 1 + 2 * level),
                                      e.popped[level],
                                      "Frame " << e.k << ": the rank level " << level
                                               << " gave out");
            }
            NS_TEST_EXPECT_MSG_EQ(Field16(p, 8), e.enqDepth, "Frame " << e.k << ": enq_qdepth");
            NS_TEST_EXPECT_MSG_EQ(Field16(p, 10), e.deqDepth, "Frame " << e.k << ": deq_qdepth");
        }
        Simulator::Destroy();
    }

    uint32_t m_queueSize; ///< QueueBufferSize
    bool m_shapingFields; ///< with ShapingFields
};

/**
 * \ingroup p4sim-tests
 * A tree of one node (Tree root: it uses LeafField leaf, always 0, and rank0)
 * is a PIFO with tail drop: the same random frames of program tree (rank0 0 to
 * 15, a load that drops) through it and through P4PifoScheduler with RankField
 * rank0 and DropPolicy Arriving give the same arrivals (times, frames,
 * enq_qdepth and deq_qdepth) and the same drops. It reads no leaf, so it also
 * runs program pifo, which has none: the burst leaves by rank.
 */
class PifoTreeOnePifoTestCase : public TestCase
{
  public:
    PifoTreeOnePifoTestCase()
        : TestCase("PIFO tree: the tree root is P4PifoScheduler with tail drop")
    {
    }

  private:
    /// \param scheduler QueueScheduler
    /// \param drops gets the frames that the queues dropped
    /// \return the frames that arrived
    std::vector<Arrival> Run(const std::string& scheduler, uint64_t* drops)
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = scheduler;
        o.program = "pifo/tree_v1model.json";
        o.queueSize = 16;
        Network net = BuildNetwork(o, &arrivals);
        Lcg lcg;
        Time t = MicroSeconds(1);
        for (uint32_t k = 0; k < 400; k++)
        {
            uint32_t payload = 64 + lcg.Next(1300);
            auto rank = static_cast<uint16_t>(lcg.Next(16));
            Simulator::Schedule(t,
                                &SendTreeFrame,
                                net.sender,
                                net.receiver->GetAddress(),
                                payload,
                                TreeFrame{0, {rank, 0, 0}});
            t += NanoSeconds(lcg.Next(90000));
        }
        Simulator::Stop(Seconds(1));
        Simulator::Run();
        *drops = net.sw->GetV1ModelCore()->GetQueueScheduler()->GetDrops();
        Simulator::Destroy();
        return arrivals;
    }

    void DoRun() override
    {
        uint64_t pifoDrops = 0;
        uint64_t treeDrops = 0;
        std::vector<Arrival> pifo =
            Run("ns3::P4PifoScheduler[RankField=rank0|DropPolicy=Arriving]", &pifoDrops);
        std::vector<Arrival> tree = Run("ns3::P4PifoTreeScheduler[Tree=root]", &treeDrops);
        NS_TEST_EXPECT_MSG_GT(pifo.size(), 100, "Too few frames arrived");
        NS_TEST_EXPECT_MSG_GT(pifoDrops, 0, "The PIFO should have dropped frames");
        NS_TEST_EXPECT_MSG_EQ(treeDrops, pifoDrops, "Other drops");
        NS_TEST_ASSERT_MSG_EQ(tree.size(), pifo.size(), "Another number of frames arrived");
        for (size_t j = 0; j < pifo.size(); j++)
        {
            // The payload holds enq_qdepth and deq_qdepth (program tree)
            if (!(tree[j] == pifo[j]) || tree[j].payload != pifo[j].payload)
            {
                NS_TEST_EXPECT_MSG_EQ(true, false, "Arrival " << j << " differs");
                break;
            }
        }

        // Program pifo has no leaf field
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = "ns3::P4PifoTreeScheduler[Tree=root|RankFields=rank]";
        Network net = BuildNetwork(o, &arrivals);
        NS_TEST_EXPECT_MSG_EQ(Join(net.sw->GetV1ModelCore()->GetSchedulerInputFields()),
                              "|scalars.metadata_t.rank",
                              "One leaf: no leaf field, the rank");
        SendBurst(net);
        Simulator::Stop(MilliSeconds(5));
        Simulator::Run();
        std::vector<uint32_t> rest;
        for (uint32_t k = 1; k < BURST_RANKS.size(); k++)
        {
            rest.push_back(k);
        }
        std::vector<uint32_t> expected = {0};
        for (uint32_t k : ByRank(rest, BURST_RANKS))
        {
            expected.push_back(k);
        }
        NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(arrivals)), Str(expected), "Not by rank");
        Simulator::Destroy();
    }
};

/**
 * \ingroup p4sim-tests
 * Shaping in the switch (ShapingFields; program tree adds a frame's delays to
 * its ingress timestamp). The switch starts at 1 ms, so its clock is 1 ms
 * behind the simulation's, and gets a burst 2 ms later (so that a time taken
 * as a delay, a delay as a time, or the switch's clock as the simulation's, is
 * far off); frame k has 200 + k bytes, about 17 us at 100 Mbps:
 * - A held class: Tree root(a,b); a's three frames have the smaller rank, but
 *   their references in the root wait 500 us; b's three leave first, the port
 *   is idle until a's time, and a's first frame arrives 500 us after b's first
 *   (the switch wakes the port).
 * - Pacing: Tree root; frame k (of six) waits k x 100 us in the leaf, with ranks
 *   against the order of the frames: they leave in their order, 100 us apart,
 *   and enq_qdepth and deq_qdepth count the waiting frames.
 * - A shaped class with priority: Tree root(a,b); a's five frames (rank 0)
 *   wait 0, 100, ..., 400 us, b's ten (rank 1) do not wait: a's frame k leaves
 *   no more than a frame of b after its time, and b's fill the gaps in order.
 * - A lower level: Tree root(a(a1,a2),b); a1's two frames have the smaller rank
 *   in node a, but their references there wait 500 us (shape1): a2's two frames
 *   leave first, a1's 500 us later. The same with ShapingFields ",shape1",
 *   which names no field for level 0.
 */
class PifoTreeShapingSchedulerTestCase : public TestCase
{
  public:
    PifoTreeShapingSchedulerTestCase()
        : TestCase("PIFO tree shaping: held frames let others pass and leave at their time")
    {
    }

  private:
    /// \param scheduler QueueScheduler
    /// \param frames the frames of the burst
    /// \return the frames that arrived
    std::vector<Arrival> Run(const std::string& scheduler, const std::vector<TreeFrame>& frames)
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = scheduler;
        o.program = "pifo/tree_v1model.json";
        Network net;
        Simulator::Schedule(MilliSeconds(1), [&]() {
            net = BuildNetwork(o, &arrivals);
            for (uint32_t k = 0; k < frames.size(); k++)
            {
                Simulator::Schedule(MilliSeconds(2),
                                    &SendTreeFrame,
                                    net.sender,
                                    net.receiver->GetAddress(),
                                    200 + k,
                                    frames[k]);
            }
        });
        Simulator::Stop(MilliSeconds(12));
        Simulator::Run();
        Simulator::Destroy();
        return arrivals;
    }

    /// \param arrivals the arrivals
    /// \param k a frame
    /// \return when frame \p k arrived, in us; -1 if it did not
    static double ArrivalUs(const std::vector<Arrival>& arrivals, uint32_t k)
    {
        for (const Arrival& a : arrivals)
        {
            if (a.size - 14 - 200 == k)
            {
                return a.time.GetSeconds() * 1e6;
            }
        }
        return -1;
    }

    void DoRun() override
    {
        const uint32_t us = 1000; // ns

        // A held class
        std::vector<TreeFrame> held;
        for (int k = 0; k < 3; k++)
        {
            held.push_back({0, {1, 0, 0}, {500 * us, 0, 0}});
        }
        for (int k = 0; k < 3; k++)
        {
            held.push_back({1, {5, 0, 0}});
        }
        std::vector<Arrival> a =
            Run("ns3::P4PifoTreeScheduler[Tree=root(a,b)|ShapingFields=shape0]", held);
        NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(a)), "3 4 5 0 1 2 ", "b passes the held class a");
        // b's first frame leaves at once; a's first, which came 0.6 us earlier
        // and 3 bytes shorter, 500 us after its arrival: about 499.2 us later
        NS_TEST_EXPECT_MSG_EQ_TOL(ArrivalUs(a, 0) - ArrivalUs(a, 3),
                                  500.0,
                                  2.0,
                                  "a's first frame arrives 500 us after b's first");

        // Pacing
        std::vector<TreeFrame> paced;
        for (uint32_t k = 0; k < 6; k++)
        {
            paced.push_back({0, {static_cast<uint16_t>(10 - k), 0, 0}, {k * 100 * us, 0, 0}});
        }
        a = Run("ns3::P4PifoTreeScheduler[Tree=root|ShapingFields=shape0]", paced);
        NS_TEST_ASSERT_MSG_EQ(Str(FrameNumbers(a)), "0 1 2 3 4 5 ", "Paced: by time");
        for (uint32_t k = 1; k < 6; k++)
        {
            NS_TEST_EXPECT_MSG_EQ_TOL(ArrivalUs(a, k) - ArrivalUs(a, k - 1),
                                      100.0,
                                      1.0,
                                      "Paced: frame " << k << " 100 us after frame " << k - 1);
        }
        // Frame 0 leaves at once; frame k finds frames 1 to k - 1 waiting in the
        // leaf, and leaves frames k + 1 to 5 there
        for (uint32_t k = 0; k < 6; k++)
        {
            NS_TEST_EXPECT_MSG_EQ(Field16(a[k].payload, 8),
                                  (k == 0 ? 0 : k - 1),
                                  "Paced: enq_qdepth of frame " << k);
            NS_TEST_EXPECT_MSG_EQ(Field16(a[k].payload, 10),
                                  (k == 0 ? 0 : 5 - k),
                                  "Paced: deq_qdepth of frame " << k);
        }

        // A shaped class with priority
        std::vector<TreeFrame> shaped;
        for (uint32_t k = 0; k < 5; k++)
        {
            shaped.push_back({0, {0, 0, 0}, {k * 100 * us, 0, 0}});
        }
        for (uint32_t k = 0; k < 10; k++)
        {
            shaped.push_back({1, {1, 0, 0}});
        }
        a = Run("ns3::P4PifoTreeScheduler[Tree=root(a,b)|ShapingFields=shape0]", shaped);
        NS_TEST_ASSERT_MSG_EQ(a.size(), 15, "All frames arrived");
        for (uint32_t k = 1; k < 5; k++)
        {
            double late = ArrivalUs(a, k) - ArrivalUs(a, 0) - k * 100.0;
            NS_TEST_EXPECT_MSG_GT_OR_EQ(late, -1.0, "a's frame " << k << " before its time");
            NS_TEST_EXPECT_MSG_LT_OR_EQ(late, 20.0, "a's frame " << k << " waited too long");
        }
        std::vector<uint32_t> b;
        for (uint32_t k : FrameNumbers(a))
        {
            if (k >= 5)
            {
                b.push_back(k);
            }
        }
        NS_TEST_EXPECT_MSG_EQ(Str(b), "5 6 7 8 9 10 11 12 13 14 ", "b's frames in their order");
        NS_TEST_EXPECT_MSG_NE(FrameNumbers(a)[1], 1, "b's frames go between a's");

        // A lower level
        for (const std::string fields : {"shape0,shape1", ",shape1"})
        {
            std::vector<TreeFrame> lower;
            for (int k = 0; k < 2; k++)
            {
                lower.push_back({0, {1, 0, 0}, {0, 500 * us, 0}});
            }
            for (int k = 0; k < 2; k++)
            {
                lower.push_back({1, {1, 5, 0}});
            }
            a = Run("ns3::P4PifoTreeScheduler[Tree=root(a(a1,a2),b)|ShapingFields=" + fields + "]",
                    lower);
            NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(a)),
                                  "2 3 0 1 ",
                                  "a2 passes a1, held in node a (" << fields << ")");
            NS_TEST_EXPECT_MSG_EQ_TOL(ArrivalUs(a, 0) - ArrivalUs(a, 2),
                                      500.0,
                                      2.0,
                                      "a1's first frame 500 us after a2's (" << fields << ")");
        }
    }
};

/**
 * \ingroup p4sim-tests
 * PifoTree's token buckets and limits by hand, with items of 100 bytes and a
 * rate of one byte per ns (8 Gbit/s) unless said otherwise:
 * - A rate alone (burst 0) spaces the class's references in the root by the
 *   bytes of the one before: the items leave at 0, 100, 200.
 * - A burst of 250 bytes lets two items out at once and the third once the
 *   bucket holds its 100 bytes (50); after an idle time the bucket is full
 *   again. A burst of 300 bytes lets three out at once.
 * - Nested rates: a at one byte per ns above a1 at 0.1: a1's backlog waits in
 *   a1, so a2's item leaves at 100, behind a1's first only.
 * - The bucket runs after the P4 program's time: an item held until 500 takes
 *   no bytes before then, so a later one passes at once. If the rate is taken
 *   away before 500, it passes no bucket.
 * - The bucket sits in front of the parent: a's references pass it at its
 *   rate, then wait in the root behind b, which has priority, and leave back
 *   to back once b is served.
 * - A limit drops the arriving item and counts it at its node; waiting items
 *   count; once one left, the next is queued.
 * - The root's rate spaces the items that Pop() gives out by their own bytes,
 *   also with a burst.
 * - With a burst at the root, the root's time depends on the next item: one
 *   that enters its leaf at 101, while its reference waits until 10000, is
 *   the next item then and passes at once, so NextDequeueTime() gives 101.
 */
class PifoTreeRateTestCase : public TestCase
{
  public:
    PifoTreeRateTestCase()
        : TestCase("PifoTree token buckets and limits: rates, bursts, nesting, limits, the root")
    {
    }

  private:
    /// \param t a tree
    /// \param times when to pop, as long as it gives out items
    /// \return "item@time " of each pop
    static std::string PopAt(PifoTree<int>& t, const std::vector<uint64_t>& times)
    {
        std::ostringstream s;
        for (uint64_t time : times)
        {
            int item = -1;
            uint32_t leaf = 0;
            TreeRanks popped{};
            while (t.Pop(&item, &leaf, &popped, time))
            {
                s << item << "@" << time << " ";
            }
        }
        return s.str();
    }

    /// Push items \p from to \p to into \p leaf of \p t at \p now, rank 0 at every level
    static void PushItems(PifoTree<int>& t, uint32_t leaf, int from, int to, uint64_t now)
    {
        for (int k = from; k <= to; k++)
        {
            int item = k;
            t.Push(leaf, TreeRanks{}, item, TreeTimes{}, now, 100);
        }
    }

    void DoRun() override
    {
        const uint64_t byte = 8000000000; // bit/s: one byte per ns
        std::string why;
        const PifoTreeShape ab = Shape("root(a,b)");
        const auto a = static_cast<uint32_t>(ab.FindNode("a"));
        NS_TEST_ASSERT_MSG_EQ(a, 1, "Node a");
        NS_TEST_EXPECT_MSG_EQ(ab.FindNode("x"), -1, "No node x");

        PifoTree<int> rate(ab, 10);
        rate.SetRate(a, byte, 0);
        PushItems(rate, 0, 1, 3, 0);
        NS_TEST_EXPECT_MSG_EQ(rate.CheckInvariant(&why), true, why);
        NS_TEST_EXPECT_MSG_EQ(rate.Waiting(), 2, "Two references wait for the bucket");
        NS_TEST_EXPECT_MSG_EQ(PopAt(rate, {0}), "1@0 ", "The first at once");
        NS_TEST_EXPECT_MSG_EQ(rate.NextDequeueTime(1), 100, "The next at 100");
        NS_TEST_EXPECT_MSG_EQ(PopAt(rate, {99, 100, 150, 200}), "2@100 3@200 ", "Every 100 ns");
        NS_TEST_EXPECT_MSG_EQ(rate.NextDequeueTime(200), PifoTree<int>::NEVER, "Empty");

        PifoTree<int> burst(ab, 10);
        burst.SetRate(a, byte, 250);
        PushItems(burst, 0, 1, 4, 0);
        NS_TEST_EXPECT_MSG_EQ(PopAt(burst, {0, 50, 150}), "1@0 2@0 3@50 4@150 ", "Burst 250");
        PushItems(burst, 0, 5, 8, 1000);
        NS_TEST_EXPECT_MSG_EQ(PopAt(burst, {1000, 1050, 1150}),
                              "5@1000 6@1000 7@1050 8@1150 ",
                              "Full again after an idle time");
        PifoTree<int> burst300(ab, 10);
        burst300.SetRate(a, byte, 300);
        PushItems(burst300, 0, 1, 4, 0);
        NS_TEST_EXPECT_MSG_EQ(PopAt(burst300, {0, 100}), "1@0 2@0 3@0 4@100 ", "Burst 300");

        // root 0, a 1, a1 2, a2 3, b 4
        PifoTree<int> nested(Shape("root(a(a1,a2),b)"), 20);
        nested.SetRate(1, byte, 0);
        nested.SetRate(2, byte / 10, 0);
        PushItems(nested, 0, 1, 5, 0);
        PushItems(nested, 1, 9, 9, 1);
        NS_TEST_EXPECT_MSG_EQ(nested.CheckInvariant(&why), true, why);
        NS_TEST_EXPECT_MSG_EQ(PopAt(nested, {0, 100, 1000, 2000}),
                              "1@0 9@100 2@1000 3@2000 ",
                              "a1's backlog does not hold a2");
        NS_TEST_EXPECT_MSG_EQ(nested.CheckInvariant(&why), true, why);

        PifoTree<int> after(ab, 10);
        after.SetRate(a, byte, 0);
        int x = 1;
        int y = 2;
        after.Push(0, TreeRanks{0, 5}, x, TreeTimes{500, 0}, 0, 100);
        after.Push(0, TreeRanks{0, 1}, y, TreeTimes{}, 10, 100);
        NS_TEST_EXPECT_MSG_EQ(PopAt(after, {10, 499, 500}), "2@10 1@500 ", "The bucket after 500");
        PifoTree<int> off(ab, 10);
        off.SetRate(a, byte, 0);
        off.Push(0, TreeRanks{}, x, TreeTimes{500, 0}, 0, 100);
        off.SetRate(a, 0, 0);
        NS_TEST_EXPECT_MSG_EQ(PopAt(off, {500}), "1@500 ", "The rate taken away while it waited");

        PifoTree<int> behind(ab, 10);
        behind.SetRate(a, byte, 0);
        int bh[] = {1, 2, 3, 9};
        for (int k = 0; k < 3; k++)
        {
            behind.Push(0, TreeRanks{1, 0}, bh[k], {}, 0, 100);
        }
        behind.Push(1, TreeRanks{0, 0}, bh[3], {}, 0, 100);
        NS_TEST_EXPECT_MSG_EQ(PopAt(behind, {250}),
                              "9@250 1@250 2@250 3@250 ",
                              "a's references passed its bucket at 0, 100 and 200 and wait "
                              "behind b, then leave back to back");

        PifoTree<int> limited(ab, 10);
        limited.SetRate(a, byte, 0);
        limited.SetLimit(a, 2);
        int items[] = {1, 2, 3, 9, 4};
        NS_TEST_EXPECT_MSG_EQ(limited.Push(0, TreeRanks{}, items[0], {}, 0, 100), true, "1");
        NS_TEST_EXPECT_MSG_EQ(limited.Push(0, TreeRanks{}, items[1], {}, 0, 100), true, "2");
        NS_TEST_EXPECT_MSG_EQ(limited.Push(0, TreeRanks{}, items[2], {}, 0, 100), false, "3");
        NS_TEST_EXPECT_MSG_EQ(limited.Push(1, TreeRanks{1}, items[3], {}, 0, 100), true, "b");
        NS_TEST_EXPECT_MSG_EQ(limited.GetLimitDrops(a), 1, "a's limit dropped one");
        NS_TEST_EXPECT_MSG_EQ(limited.GetLimitDrops(0), 0, "The root has no limit");
        NS_TEST_EXPECT_MSG_EQ(limited.GetDrops(), 1, "All drops");
        NS_TEST_EXPECT_MSG_EQ(limited.LeafSize(0), 2, "a holds two, one waiting");
        NS_TEST_EXPECT_MSG_EQ(limited.CheckInvariant(&why), true, why);
        NS_TEST_EXPECT_MSG_EQ(PopAt(limited, {0}), "1@0 9@0 ", "a first, then b");
        NS_TEST_EXPECT_MSG_EQ(limited.Push(0, TreeRanks{}, items[4], {}, 0, 100),
                              true,
                              "Room again");
        NS_TEST_EXPECT_MSG_EQ(PopAt(limited, {100, 200}), "2@100 4@200 ", "At a's rate");

        PifoTree<int> port(ab, 10);
        port.SetRate(0, byte, 0);
        int p[] = {1, 2, 3};
        port.Push(0, TreeRanks{0, 0}, p[0], {}, 0, 100);
        port.Push(0, TreeRanks{0, 0}, p[1], {}, 0, 50);
        port.Push(1, TreeRanks{1, 0}, p[2], {}, 0, 200);
        NS_TEST_EXPECT_MSG_EQ(PopAt(port, {0}), "1@0 ", "The first at once");
        NS_TEST_EXPECT_MSG_EQ(port.NextDequeueTime(0), 100, "The root waits for the bytes of 1");
        NS_TEST_EXPECT_MSG_EQ(PopAt(port, {100, 149, 150}), "2@100 3@150 ", "Then those of 2");
        NS_TEST_EXPECT_MSG_EQ(port.NextDequeueTime(150), PifoTree<int>::NEVER, "Empty");
        PifoTree<int> portBurst(ab, 10);
        portBurst.SetRate(0, byte, 150);
        portBurst.Push(0, TreeRanks{0, 0}, p[0], {}, 0, 100);
        portBurst.Push(0, TreeRanks{0, 0}, p[1], {}, 0, 50);
        portBurst.Push(1, TreeRanks{1, 0}, p[2], {}, 0, 200);
        NS_TEST_EXPECT_MSG_EQ(PopAt(portBurst, {0, 150}), "1@0 2@0 3@150 ", "The root's burst");

        PifoTree<int> head(ab, 10);
        head.SetRate(0, byte, 1500);
        int h[] = {1, 2, 3};
        head.Push(0, TreeRanks{0, 0}, h[0], {}, 0, 1500);
        NS_TEST_EXPECT_MSG_EQ(PopAt(head, {0}), "1@0 ", "The first at once");
        head.Push(0, TreeRanks{0, 10}, h[1], {}, 0, 1000);
        NS_TEST_EXPECT_MSG_EQ(head.NextDequeueTime(0), 1000, "2 waits for its 1000 bytes");
        head.Push(0, TreeRanks{0, 1}, h[2], TreeTimes{10000, 101}, 1, 100);
        NS_TEST_EXPECT_MSG_EQ(head.NextDequeueTime(1), 101, "3 may be the next item at 101");
        NS_TEST_EXPECT_MSG_EQ(PopAt(head, {101, 9999, 10000}),
                              "3@101 2@10000 ",
                              "3 passes at once; 2 then waits for 3's reference");
    }
};

/**
 * \ingroup p4sim-tests
 * PifoTree with token buckets and limits against NaiveShapedTree: on four
 * shapes, ten rounds each of random rates (on about half of the nodes, the root
 * too: a reference every 1 to 30 ns, bursts of 0 to 3000 bytes), limits (on a
 * third of the nodes), capacities, and in every other round P4 times; then
 * random pushes of 1 to 1500 bytes (some to a missing leaf) and pops while the
 * time goes on by 0 to 3 ns per step, and now and then by up to 5 us: the same
 * drops, items, leaves and ranks given out, next dequeue times and leaf sizes,
 * and the invariant after each step. Without the reference, no item leaves
 * before the next dequeue time of the step before, and a copy of the tree
 * gives out nothing at a random time between now and the next dequeue time.
 */
class PifoTreeRateRandomTestCase : public TestCase
{
  public:
    PifoTreeRateRandomTestCase()
        : TestCase("PifoTree: random operations with token buckets and limits give what a "
                   "plain reference gives")
    {
    }

  private:
    void DoRun() override
    {
        std::mt19937_64 rng(44);
        uint64_t held = 0;       // pops that found items, none of which could leave
        uint64_t later = 0;      // next dequeue times after now
        uint64_t limitDrops = 0; // drops for limits
        uint64_t pops = 0;       // items given out
        uint64_t waited = 0;     // items given out at a next dequeue time after the step before
        uint64_t tried = 0;      // pops of a copy before the next dequeue time
        for (const char* text :
             {"root", "root(a,b)", "root(a(f0,f1),b)", "r(x(a,b,c),y(d(e,f)),g)"})
        {
            PifoTreeShape shape = Shape(text);
            for (int round = 0; round < 10; round++)
            {
                size_t capacity = 1 + rng() % 40;
                PifoTree<int> tree(shape, capacity);
                NaiveShapedTree naive(shape, capacity);
                for (uint32_t n = 0; n < shape.GetNodes(); n++)
                {
                    if (rng() % 2)
                    {
                        uint64_t rate = 200000000000ULL + rng() % 4000000000000ULL;
                        uint64_t burst = rng() % 3 ? rng() % 3000 : 0;
                        tree.SetRate(n, rate, burst);
                        naive.SetRate(n, rate, burst);
                    }
                    if (rng() % 3 == 0)
                    {
                        size_t limit = 1 + rng() % 10;
                        tree.SetLimit(n, limit);
                        naive.SetLimit(n, limit);
                    }
                }
                uint64_t now = 0;
                uint64_t promised = PifoTree<int>::NEVER; // the next dequeue time after a step
                for (int op = 0; op < 2000; op++)
                {
                    const uint64_t before = now;
                    now += rng() % 50 == 0 ? rng() % 5000 : rng() % 4;
                    if (rng() % 100 < 55)
                    {
                        auto leaf = static_cast<uint32_t>(rng() % (shape.GetLeaves() + 1));
                        TreeRanks ranks{};
                        for (uint64_t& r : ranks)
                        {
                            r = rng() % (round % 4 < 2 ? 5 : 1000);
                        }
                        TreeTimes times{};
                        for (uint64_t& t : times)
                        {
                            t = round % 2 && rng() % 2 ? now + rng() % 20 : 0;
                        }
                        uint64_t bytes = 1 + rng() % 1500;
                        int item = op;
                        bool pushed = tree.Push(leaf, ranks, item, times, now, bytes);
                        NS_TEST_ASSERT_MSG_EQ(pushed,
                                              naive.Push(leaf, ranks, op, times, now, bytes),
                                              text << ", round " << round << ", push " << op);
                    }
                    else
                    {
                        int a = -1;
                        int b = -1;
                        uint32_t leafA = 99;
                        uint32_t leafB = 99;
                        TreeRanks poppedA{};
                        TreeRanks poppedB{};
                        size_t size = tree.Size();
                        bool popped = tree.Pop(&a, &leafA, &poppedA, now);
                        NS_TEST_ASSERT_MSG_EQ(popped,
                                              naive.Pop(&b, &leafB, &poppedB, now),
                                              text << ", round " << round << ", pop " << op);
                        NS_TEST_ASSERT_MSG_EQ(a, b, text << ": the item of pop " << op);
                        NS_TEST_ASSERT_MSG_EQ(leafA, leafB, text << ": the leaf of pop " << op);
                        NS_TEST_ASSERT_MSG_EQ((poppedA == poppedB),
                                              true,
                                              text << ": the ranks of pop " << op);
                        held += !popped && size > 0 ? 1 : 0;
                        pops += popped ? 1 : 0;
                        // Without the reference: nothing was pushed since the
                        // last step, so no item leaves before the time it gave
                        NS_TEST_ASSERT_MSG_EQ((popped && now < promised),
                                              false,
                                              text << ", round " << round << ": pop " << op
                                                   << " at " << now << ", the next dequeue "
                                                   << "time was " << promised);
                        waited += popped && promised > before ? 1 : 0;
                    }
                    uint64_t next = tree.NextDequeueTime(now);
                    promised = next;
                    if (next > now && next != PifoTree<int>::NEVER)
                    {
                        // A copy, so that the run goes on as before
                        PifoTree<int> copy = tree;
                        const uint64_t at = now + rng() % (next - now);
                        int item = -1;
                        uint32_t leaf = 0;
                        TreeRanks popped{};
                        NS_TEST_ASSERT_MSG_EQ(copy.Pop(&item, &leaf, &popped, at),
                                              false,
                                              text << ", round " << round << ": a pop at " << at
                                                   << " after " << op
                                                   << ", before the next dequeue time " << next);
                        tried++;
                    }
                    NS_TEST_ASSERT_MSG_EQ(next,
                                          naive.NextDequeueTime(now),
                                          text << ", round " << round << ": the next dequeue "
                                               << "time after " << op);
                    later += next > now && next != PifoTree<int>::NEVER ? 1 : 0;
                    NS_TEST_ASSERT_MSG_EQ(tree.GetDrops(), naive.GetDrops(), text << ": drops");
                    if (op % 10 == 0)
                    {
                        for (uint32_t leaf = 0; leaf < shape.GetLeaves(); leaf++)
                        {
                            NS_TEST_ASSERT_MSG_EQ(tree.LeafSize(leaf),
                                                  naive.LeafSize(leaf),
                                                  text << ": leaf " << leaf << " after " << op);
                        }
                    }
                    std::string why;
                    NS_TEST_ASSERT_MSG_EQ(tree.CheckInvariant(&why), true, text << ": " << why);
                }
                for (uint32_t n = 0; n < shape.GetNodes(); n++)
                {
                    NS_TEST_ASSERT_MSG_EQ(tree.GetLimitDrops(n),
                                          naive.GetLimitDrops(n),
                                          text << ", round " << round << ": limit drops " << n);
                    limitDrops += tree.GetLimitDrops(n);
                }
            }
        }
        // The case tests something (7515, 24543, 4772, 23934, 3381 and 24543
        // when written): items held back, next dequeue times after now, drops
        // for limits, items given out, items given out at a next dequeue time
        // after the step before, and pops of a copy before the next time
        NS_TEST_EXPECT_MSG_GT(held, 3000, "Too few pops held back by the buckets");
        NS_TEST_EXPECT_MSG_GT(later, 10000, "Too few next dequeue times after now");
        NS_TEST_EXPECT_MSG_GT(limitDrops, 2000, "Too few drops for limits");
        NS_TEST_EXPECT_MSG_GT(pops, 10000, "Too few items given out");
        NS_TEST_EXPECT_MSG_GT(waited, 1000, "Too few items given out at a later next time");
        NS_TEST_EXPECT_MSG_GT(tried, 10000, "Too few pops of a copy before the next time");
    }
};

/**
 * \ingroup p4sim-tests
 * Token buckets and limits in the switch (NodeRates, NodeLimits; program tree
 * without delays). As in the shaping case, the switch starts at 1 ms and gets
 * a burst 2 ms later, frame k with 200 + k bytes of payload: L(k) = 214 + k
 * bytes, as packet_length counts it, 0.8 us per byte at 10 Mbps and 0.08 us at
 * the port's 100 Mbps. At the receiver, two frames that left the switch d
 * apart arrive d + (L(k) - L(k - 1)) x 0.08 us apart.
 * - Tree root(a,b), a at 10 Mbps: frame 0 of a leaves at once, frame k once
 *   the bucket holds its bytes, L(k - 1) x 0.8 us after frame k - 1.
 * - a at 10 Mbps with a burst of 645 bytes (frames 0 to 2): the three leave back
 *   to back; frame 3 leaves L(3) x 0.8 us after frame 0, frame k > 3 L(k) x 0.8
 *   us after frame k - 1.
 * - a at 10 Mbps with a limit of 3: frame 0 leaves at once, 1 to 3 wait, 4 and
 *   5 are dropped and counted (GetDrops(), GetNodeDrops("a")); a frame to b
 *   that comes last passes them.
 * - Tree root at 10 Mbps, frame 0 with the largest rank, then falling ranks:
 *   frame 0 leaves at once, then the others by rank, each L(previous) x 0.8 us
 *   after the one before.
 */
class PifoTreeRateSchedulerTestCase : public TestCase
{
  public:
    PifoTreeRateSchedulerTestCase()
        : TestCase("PIFO tree token buckets and limits: frames at their rate, a burst at once, "
                   "limits drop")
    {
    }

  private:
    /// The drops of a run: all, and those at node a and b
    struct Drops
    {
        uint64_t all; ///< GetDrops()
        uint64_t a;   ///< GetNodeDrops("a")
        uint64_t b;   ///< GetNodeDrops("b")
    };

    /// \param scheduler QueueScheduler
    /// \param frames the frames of the burst
    /// \param drops if not null, gets the drops (a tree with nodes a and b)
    /// \return the frames that arrived
    std::vector<Arrival> Run(const std::string& scheduler,
                             const std::vector<TreeFrame>& frames,
                             Drops* drops = nullptr)
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = scheduler;
        o.program = "pifo/tree_v1model.json";
        Network net;
        Simulator::Schedule(MilliSeconds(1), [&]() {
            net = BuildNetwork(o, &arrivals);
            for (uint32_t k = 0; k < frames.size(); k++)
            {
                Simulator::Schedule(MilliSeconds(2),
                                    &SendTreeFrame,
                                    net.sender,
                                    net.receiver->GetAddress(),
                                    200 + k,
                                    frames[k]);
            }
        });
        Simulator::Stop(MilliSeconds(12));
        Simulator::Run();
        if (drops)
        {
            Ptr<P4PifoTreeScheduler> tree =
                DynamicCast<P4PifoTreeScheduler>(net.sw->GetV1ModelCore()->GetQueueScheduler());
            *drops = {tree->GetDrops(), tree->GetNodeDrops("a"), tree->GetNodeDrops("b")};
        }
        Simulator::Destroy();
        return arrivals;
    }

    /// \param arrivals the arrivals
    /// \param k a frame
    /// \return when frame \p k arrived, in us; -1 if it did not
    static double ArrivalUs(const std::vector<Arrival>& arrivals, uint32_t k)
    {
        for (const Arrival& a : arrivals)
        {
            if (a.size - 14 - 200 == k)
            {
                return a.time.GetSeconds() * 1e6;
            }
        }
        return -1;
    }

    void DoRun() override
    {
        auto bytes = [](uint32_t k) { return 214.0 + k; };
        // Frames k and j: the gap at the receiver when they left the switch d us apart
        auto gap = [&bytes](uint32_t k, uint32_t j, double d) {
            return d + (bytes(k) - bytes(j)) * 0.08;
        };
        std::vector<TreeFrame> six(6, TreeFrame{0, {0, 0, 0}});

        std::vector<Arrival> a =
            Run("ns3::P4PifoTreeScheduler[Tree=root(a,b)|NodeRates=a:10Mbps]", six);
        NS_TEST_ASSERT_MSG_EQ(Str(FrameNumbers(a)), "0 1 2 3 4 5 ", "Rate: all, in order");
        for (uint32_t k = 1; k < 6; k++)
        {
            NS_TEST_EXPECT_MSG_EQ_TOL(ArrivalUs(a, k) - ArrivalUs(a, k - 1),
                                      gap(k, k - 1, bytes(k - 1) * 0.8),
                                      0.01,
                                      "Rate: frame " << k);
        }

        a = Run("ns3::P4PifoTreeScheduler[Tree=root(a,b)|NodeRates=a:10Mbps:645]", six);
        NS_TEST_ASSERT_MSG_EQ(Str(FrameNumbers(a)), "0 1 2 3 4 5 ", "Burst: all, in order");
        for (uint32_t k = 1; k < 3; k++)
        {
            NS_TEST_EXPECT_MSG_EQ_TOL(ArrivalUs(a, k) - ArrivalUs(a, k - 1),
                                      bytes(k) * 0.08,
                                      0.01,
                                      "Burst: frame " << k << " back to back");
        }
        NS_TEST_EXPECT_MSG_EQ_TOL(ArrivalUs(a, 3) - ArrivalUs(a, 0),
                                  gap(3, 0, bytes(3) * 0.8),
                                  0.01,
                                  "Burst: frame 3");
        for (uint32_t k = 4; k < 6; k++)
        {
            NS_TEST_EXPECT_MSG_EQ_TOL(ArrivalUs(a, k) - ArrivalUs(a, k - 1),
                                      gap(k, k - 1, bytes(k) * 0.8),
                                      0.01,
                                      "Burst: frame " << k);
        }

        std::vector<TreeFrame> seven = six;
        seven.push_back(TreeFrame{1, {1, 0, 0}});
        Drops drops{};
        a = Run("ns3::P4PifoTreeScheduler[Tree=root(a,b)|NodeRates=a:10Mbps|NodeLimits=a:3]",
                seven,
                &drops);
        NS_TEST_EXPECT_MSG_EQ(Str(FrameNumbers(a)), "0 6 1 2 3 ", "Limit: 4 and 5 dropped");
        NS_TEST_EXPECT_MSG_EQ(drops.all, 2, "Limit: drops");
        NS_TEST_EXPECT_MSG_EQ(drops.a, 2, "Limit: drops at a");
        NS_TEST_EXPECT_MSG_EQ(drops.b, 0, "Limit: none at b");

        std::vector<TreeFrame> ranked;
        for (uint16_t k = 0; k < 6; k++)
        {
            ranked.push_back(TreeFrame{0, {static_cast<uint16_t>(k == 0 ? 9 : 6 - k), 0, 0}});
        }
        a = Run("ns3::P4PifoTreeScheduler[Tree=root|NodeRates=root:10Mbps]", ranked);
        NS_TEST_ASSERT_MSG_EQ(Str(FrameNumbers(a)), "0 5 4 3 2 1 ", "Root: by rank");
        for (size_t j = 1; j < a.size(); j++)
        {
            uint32_t k = FrameNumbers(a)[j];
            uint32_t before = FrameNumbers(a)[j - 1];
            NS_TEST_EXPECT_MSG_EQ_TOL(ArrivalUs(a, k) - ArrivalUs(a, before),
                                      gap(k, before, bytes(before) * 0.8),
                                      0.01,
                                      "Root: frame " << k);
        }
    }
};

/**
 * \ingroup p4sim-tests
 * PIFOs in a PSA switch (program fields_psa, whose ingress writes the rank
 * into meta.a: etherType[7:0] = rank << 4). After frame 0, which leaves at
 * once, P4PifoScheduler sends the burst by rank, back to back: L(k) x 0.08 us
 * apart at the receiver, with L(k) = 214 + k bytes. A PIFO tree whose root has
 * a rate of 10 Mbps sends it by rank too, each frame L(previous) x 0.8 us
 * after the one before left: the PSA switch gives the scheduler the frame's
 * length.
 */
class PsaPifoTestCase : public TestCase
{
  public:
    PsaPifoTestCase()
        : TestCase("PSA: a PIFO and a PIFO tree with a token bucket send by rank, the tree at "
                   "its rate")
    {
    }

  private:
    /// \param scheduler QueueScheduler
    /// \return the frames that arrived
    std::vector<Arrival> Run(const std::string& scheduler)
    {
        std::vector<Arrival> arrivals;
        Options o;
        o.scheduler = scheduler;
        o.arch = P4SWITCH_ARCH_PSA;
        o.program = "pifo/fields_psa.json";
        Network net = BuildNetwork(o, &arrivals);
        SendBurst(net);
        Simulator::Stop(MilliSeconds(10));
        Simulator::Run();
        Simulator::Destroy();
        return arrivals;
    }

    void DoRun() override
    {
        auto bytes = [](uint32_t k) { return 214.0 + k; };
        std::vector<uint32_t> rest;
        for (uint32_t k = 1; k < BURST_RANKS.size(); k++)
        {
            rest.push_back(k);
        }
        std::vector<uint32_t> expected = {0};
        for (uint32_t k : ByRank(rest, BURST_RANKS))
        {
            expected.push_back(k);
        }
        for (bool tree : {false, true})
        {
            const std::string name = tree ? "PIFO tree" : "PIFO";
            std::vector<Arrival> a =
                Run(tree ? "ns3::P4PifoTreeScheduler[Tree=root|RankFields=a|NodeRates=root:10Mbps]"
                         : "ns3::P4PifoScheduler[RankField=a]");
            std::vector<uint32_t> ks = FrameNumbers(a);
            NS_TEST_ASSERT_MSG_EQ(Str(ks), Str(expected), name << ": not by rank");
            for (size_t j = 1; j < a.size(); j++)
            {
                double gap = (a[j].time - a[j - 1].time).GetSeconds() * 1e6;
                // Back to back: the time frame j takes at 100 Mbps. At 10 Mbps:
                // it leaves when the bucket holds the bytes of the one before
                double want =
                    tree ? bytes(ks[j - 1]) * 0.8 + (bytes(ks[j]) - bytes(ks[j - 1])) * 0.08
                         : bytes(ks[j]) * 0.08;
                NS_TEST_EXPECT_MSG_EQ_TOL(gap, want, 0.01, name << ": frame " << ks[j]);
            }
        }
    }
};

/**
 * \ingroup p4sim-tests
 * The queue schedulers of v1model and PSA switches
 */
static class P4QueueSchedulerTestSuite : public TestSuite
{
  public:
    P4QueueSchedulerTestSuite()
        : TestSuite("p4-queue-scheduler", TestSuite::Type::UNIT)
    {
        AddTestCase(new StrictPrioritySchedulerTestCase(false), P4SIM_TEST_QUICK);
        AddTestCase(new StrictPrioritySchedulerTestCase(true), P4SIM_TEST_QUICK);
        AddTestCase(new PsaQueuesTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoQueuesTestCase(), P4SIM_TEST_QUICK);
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
        AddTestCase(new SchedulerFieldsTestCase(false), P4SIM_TEST_QUICK);
        AddTestCase(new SchedulerFieldsTestCase(true), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeShapeTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeRandomTestCase(false), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeSchedulerTestCase(128, false), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeSchedulerTestCase(4, false), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeOnePifoTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeShapingTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeRandomTestCase(true), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeSchedulerTestCase(128, true), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeShapingSchedulerTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeRateTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeRateRandomTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PifoTreeRateSchedulerTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new PsaPifoTestCase(), P4SIM_TEST_QUICK);
    }
} g_p4QueueSchedulerTestSuite;
