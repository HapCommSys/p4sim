/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

#ifndef P4_PIFO_TREE_SCHEDULER_H
#define P4_PIFO_TREE_SCHEDULER_H

#include "ns3/p4-pifo-tree.h"
#include "ns3/p4-queue-scheduler.h"

#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ns3
{

/**
 * \ingroup p4sim
 * \brief Hierarchical programmable scheduling: one PIFO tree (Sivaraman et al.,
 * SIGCOMM 2016) per port, of the shape Tree, such as "root(a(f0,f1),b)".
 *
 * Each node of the tree is a PIFO. The P4 program puts each packet into a leaf
 * (LeafField; the leaves are numbered in the order of the text, f0 = 0, f1 = 1,
 * b = 2) and gives it a rank for each level on the path to that leaf
 * (RankFields, from the root down: in the example f0 needs two ranks below the
 * root, b one). The switch reads them when the packet enters its queue. To send
 * a packet, the root gives out its smallest rank, which names a child; that
 * child gives out its smallest rank, and so on down to a leaf, whose packet with
 * the smallest rank leaves. Before the egress, the switch writes the rank that
 * each level gave out into DequeueRankFields: above the leaf they need not be
 * the packet's own ranks, and a P4 program that keeps a virtual time per node
 * needs them (see p4-pifo-hpfq).
 *
 * Shaping (ShapingFields; the shaping transactions of the paper): the P4
 * program may give each level a time before which the packet's element of that
 * level does not enter its node: the packet in its leaf, or above it the
 * reference to the child on its path. A time at level 0 thus holds the root's
 * reference to the packet's class, which shapes the class: the root does not
 * schedule the class more often than its references come in. An element waits
 * at least as long as the one below it. The port stays idle while all its
 * packets wait (non-work-conserving), and the switch wakes it when the next one
 * may leave. The times are in the switch's clock (ns, as
 * ingress_global_timestamp; PSA: ingress_timestamp), so the ingress computes
 * them, for example to pace
 * each flow (doc/switch.md); a fixed rate per node needs no P4 code (NodeRates,
 * below). A reference names a node, not a
 * packet: a packet of a shaped class without a time lets one of the class's
 * waiting packets out at once. Unlike the paper, where the
 * parent's transactions run when the element comes out of the shaper, all ranks
 * are computed in the ingress.
 *
 * Token buckets and backlog limits per node, without P4 code (NodeRates,
 * NodeLimits): a node's rate limits how fast references to it enter its
 * parent, with a burst in bytes (the shaping of the PIFO paper); the parent
 * then schedules them by rank, so references that waited behind a sibling
 * leave back to back once it is served. The rate holds over time, and exactly
 * at the output when the node has priority. The root's rate shapes the port. A
 * node's limit caps the packets in its subtree; more are dropped when they
 * arrive. With ShapingFields too, an element waits for the P4 program's time,
 * then for the bucket. The buckets count the frame's bytes as they entered the
 * switch (packet_length in v1model). A reference names a node: a bucket counts the bytes
 * of the packet whose reference it holds, so it counts the bytes that leave
 * exactly when the node sends its packets in their order of arrival and its
 * references reach the bucket in that order too (no ShapingFields time holds
 * them and no node below has a rate).
 *
 * Each tree holds QueueBufferSize packets, for the whole port, the waiting ones
 * too; a full tree, or a leaf that does not exist, drops the arriving packet.
 * enq_qdepth and deq_qdepth count the packets of the packet's leaf, the
 * waiting ones too (the switch's qid is the leaf). set_queue_depth without a
 * priority sets the capacity of a port's tree or of all; set_queue_rate and
 * set_queue_depth for one priority do not apply (ignored with a warning).
 *
 * The text "root" is one PIFO: with DropPolicy Arriving, P4PifoScheduler. A
 * tree of one leaf reads no LeafField.
 */
class P4PifoTreeScheduler : public P4QueueScheduler
{
  public:
    /**
     * \brief Get the type ID.
     * \return the object TypeId
     */
    static TypeId GetTypeId();

    void Configure(uint32_t switchId, size_t capacity, size_t nbPriorities) override;
    /// \return LeafField, a field of RankFields per level, then those of ShapingFields
    std::vector<P4SchedulerField> GetInputFields() const override;
    /// \return the fields of DequeueRankFields
    std::vector<P4SchedulerField> GetOutputFields() const override;
    size_t GetEnqueueDepth(uint32_t port, const P4QueueMetadata& meta) const override;
    bool Enqueue(uint32_t port,
                 const P4QueueMetadata& meta,
                 PacketPtr& packet,
                 PacketPtr* pushedOut) override;
    bool Dequeue(uint32_t port, PacketPtr* packet, P4DequeueInfo* info) override;
    Time GetNextDequeueTime(uint32_t port) override;
    size_t GetSize(uint32_t port) const override;
    uint64_t GetDrops() const override;
    int SetCapacity(size_t port, size_t priority, size_t packets) override;
    int SetPortCapacity(size_t port, size_t packets) override;
    int SetAllCapacities(size_t packets) override;
    int SetRate(size_t port, size_t priority, uint64_t pps) override;
    int SetPortRate(size_t port, uint64_t pps) override;
    int SetAllRates(uint64_t pps) override;
    size_t GetCapacity(size_t port, size_t priority) const override;
    uint64_t GetRate(size_t port, size_t priority) const override;

    /// \return the shape of the trees, once configured
    const PifoTreeShape& GetShape() const;

    /// \return the packets dropped because their leaf does not exist
    uint64_t GetLeafDrops() const;

    /// \param node the name of a node of the tree
    /// \return the packets dropped because \p node held its limit (NodeLimits),
    ///         at all ports
    uint64_t GetNodeDrops(const std::string& node) const;

  private:
    using Tree = PifoTree<PacketPtr>; ///< the tree of a port

    /// A token bucket of NodeRates
    struct NodeRate
    {
        uint32_t node;  ///< the node
        uint64_t rate;  ///< bit/s
        uint64_t burst; ///< bytes
    };

    /// \param text "node:rate[:burst],..."
    /// \param where for messages
    /// \return the token buckets; aborts on a mistake
    std::vector<NodeRate> ParseNodeRates(const std::string& text, const std::string& where) const;

    /// \param text "node:packets,..."
    /// \param where for messages
    /// \return the limit of each node named; aborts on a mistake
    std::vector<std::pair<uint32_t, size_t>> ParseNodeLimits(const std::string& text,
                                                             const std::string& where) const;

    /// \return the simulation time in ns, the clock of the trees
    static uint64_t Now();

    /// \return the latest time of a waiting element, in ns: the end of ns-3's
    ///         time at its resolution
    static uint64_t MaxTime();

    /// \param port a port
    /// \return its tree, created with the default capacity if it has none
    Tree& GetTree(size_t port);

    /// \param port a port
    /// \return its tree, or nullptr if it has none yet
    const Tree* FindTree(size_t port) const;

    /// Print once per command that \p command does not apply to PIFO trees
    void WarnIgnored(const std::string& command);

    std::string m_treeText;                                ///< "Tree" attribute
    std::string m_leafField;                               ///< "LeafField" attribute
    std::string m_rankFieldsText;                          ///< "RankFields" attribute
    std::string m_dequeueRankFieldsText;                   ///< "DequeueRankFields" attribute
    std::string m_shapingFieldsText;                       ///< "ShapingFields" attribute
    std::string m_nodeRatesText;                           ///< "NodeRates" attribute
    std::string m_nodeLimitsText;                          ///< "NodeLimits" attribute
    PifoTreeShape m_shape;                                 ///< the shape, from Tree
    std::vector<NodeRate> m_nodeRates;                     ///< from NodeRates
    std::vector<std::pair<uint32_t, size_t>> m_nodeLimits; ///< from NodeLimits
    std::vector<std::string> m_rankFields;                 ///< a field per level, from RankFields
    std::vector<std::string> m_dequeueRankFields;          ///< from DequeueRankFields
    std::vector<std::string> m_shapingFields;              ///< from ShapingFields
    uint32_t m_switchId{0};                                ///< for messages
    size_t m_capacity{0};                                  ///< the capacity of a new tree
    std::unordered_map<size_t, Tree> m_trees;              ///< by port
    uint64_t m_leafDrops{0};        ///< packets with a leaf that does not exist
    bool m_warnedNever{false};      ///< warned of a time beyond ns-3's end
    bool m_warnedNoBytes{false};    ///< warned of a packet without its length
    std::set<std::string> m_warned; ///< the commands warned about
};

} // namespace ns3

#endif // P4_PIFO_TREE_SCHEDULER_H
