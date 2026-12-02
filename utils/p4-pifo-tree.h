/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

#ifndef P4_PIFO_TREE_H
#define P4_PIFO_TREE_H

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ns3
{

/**
 * @brief The shape of a PIFO tree, from a text such as "root(a(f0,f1),b)"
 *
 * A node is a name of letters, digits and '_', followed by its children in
 * parentheses, separated by commas; the names are unique. The leaves are
 * numbered in the order in which they appear (in the example f0 = 0, f1 = 1,
 * b = 2). The root has depth 0; the tree has at most MAX_LEVELS levels, so a
 * leaf has a depth below MAX_LEVELS. Spaces between the names are ignored.
 */
class PifoTreeShape
{
  public:
    static constexpr size_t MAX_LEVELS = 4; ///< the most levels, depth 0 to 3

    /// A node of the tree
    struct Node
    {
        std::string name; ///< its name
        int parent;       ///< the parent node, -1 for the root
        uint32_t depth;   ///< 0 for the root
        int leaf;         ///< its number as a leaf, -1 for an inner node
    };

    /**
     * @brief Read a tree from \p text
     * @param text the tree, such as "root(a(f0,f1),b)"
     * @param shape gets the tree
     * @param error gets the reason if \p text is no tree
     * @return false if \p text is no tree
     */
    static bool Parse(const std::string& text, PifoTreeShape* shape, std::string* error)
    {
        PifoTreeShape s;
        size_t pos = 0;
        std::set<std::string> names;
        if (!s.ParseNode(text, &pos, -1, 0, &names, error))
        {
            return false;
        }
        SkipSpaces(text, &pos);
        if (pos != text.size())
        {
            *error = "unexpected '" + text.substr(pos, 1) + "' at position " + std::to_string(pos);
            return false;
        }
        *shape = std::move(s);
        return true;
    }

    /// @return the number of nodes; 0 for a shape that was not parsed
    size_t GetNodes() const
    {
        return m_nodes.size();
    }

    /// @return the number of leaves
    size_t GetLeaves() const
    {
        return m_leafNodes.size();
    }

    /// @return the levels: the depth of the deepest leaf + 1
    size_t GetLevels() const
    {
        return m_levels;
    }

    /// @param node a node, below GetNodes(); 0 is the root
    /// @return the node
    const Node& GetNode(uint32_t node) const
    {
        return m_nodes[node];
    }

    /// @param leaf a leaf, below GetLeaves()
    /// @return its node
    uint32_t GetLeafNode(uint32_t leaf) const
    {
        return m_leafNodes[leaf];
    }

    /// @param name a node's name
    /// @return the node, -1 if the tree has no such node
    int FindNode(const std::string& name) const
    {
        for (size_t n = 0; n < m_nodes.size(); n++)
        {
            if (m_nodes[n].name == name)
            {
                return static_cast<int>(n);
            }
        }
        return -1;
    }

    /// @return the tree as text, without spaces
    std::string ToString() const
    {
        return m_nodes.empty() ? "" : Write(0);
    }

  private:
    /// Move \p pos past the spaces of \p t
    static void SkipSpaces(const std::string& t, size_t* pos)
    {
        while (*pos < t.size() && std::isspace(static_cast<unsigned char>(t[*pos])))
        {
            (*pos)++;
        }
    }

    /// Read the node at \p pos of \p t and its subtree
    bool ParseNode(const std::string& t,
                   size_t* pos,
                   int parent,
                   uint32_t depth,
                   std::set<std::string>* names,
                   std::string* error)
    {
        SkipSpaces(t, pos);
        size_t start = *pos;
        while (*pos < t.size() &&
               (std::isalnum(static_cast<unsigned char>(t[*pos])) || t[*pos] == '_'))
        {
            (*pos)++;
        }
        if (*pos == start)
        {
            *error = "a node name expected at position " + std::to_string(start);
            return false;
        }
        std::string name = t.substr(start, *pos - start);
        if (!names->insert(name).second)
        {
            *error = "node name '" + name + "' appears twice";
            return false;
        }
        if (depth >= MAX_LEVELS)
        {
            *error = "node '" + name + "' is deeper than " + std::to_string(MAX_LEVELS) +
                     " levels allow";
            return false;
        }
        auto self = static_cast<uint32_t>(m_nodes.size());
        m_nodes.push_back({name, parent, depth, -1});
        SkipSpaces(t, pos);
        if (*pos < t.size() && t[*pos] == '(')
        {
            (*pos)++;
            while (true)
            {
                if (!ParseNode(t, pos, static_cast<int>(self), depth + 1, names, error))
                {
                    return false;
                }
                SkipSpaces(t, pos);
                if (*pos < t.size() && t[*pos] == ',')
                {
                    (*pos)++;
                    continue;
                }
                break;
            }
            if (*pos >= t.size() || t[*pos] != ')')
            {
                *error = "')' expected at position " + std::to_string(*pos);
                return false;
            }
            (*pos)++;
        }
        else
        {
            m_nodes[self].leaf = static_cast<int>(m_leafNodes.size());
            m_leafNodes.push_back(self);
            m_levels = std::max<size_t>(m_levels, depth + 1);
        }
        return true;
    }

    /// The subtree of \p node as text
    std::string Write(uint32_t node) const
    {
        std::string children;
        for (uint32_t c = 0; c < m_nodes.size(); c++)
        {
            if (m_nodes[c].parent == static_cast<int>(node))
            {
                children += (children.empty() ? "" : ",") + Write(c);
            }
        }
        return children.empty() ? m_nodes[node].name : m_nodes[node].name + "(" + children + ")";
    }

    std::vector<Node> m_nodes;         ///< in the order of the text; 0 is the root
    std::vector<uint32_t> m_leafNodes; ///< the node of each leaf
    size_t m_levels{0};                ///< the depth of the deepest leaf + 1
};

/**
 * @brief A PIFO tree (Sivaraman et al., SIGCOMM 2016) for one output port: each
 * node is a PIFO; the leaves hold items, the inner nodes references to their
 * children. Every node gives out its smallest rank first, of equal ranks the
 * one that came first.
 *
 * Push(leaf, ranks, item): the item enters its leaf with the rank of the
 * leaf's level, and each node above it gets a reference to its child on the
 * path, with the rank of the node's own level (ranks[0] for the root). Pop():
 * the root gives out its smallest reference, which names a child; that child
 * gives out its smallest element, and so on down to a leaf, whose smallest item
 * leaves. A reference names a child, not an item: the ranks that the levels
 * above a leaf give out may belong to other items (Pop() reports them).
 * A full tree (capacity items) drops the arriving item, and so does a node that
 * holds its limit of items (SetLimit()).
 *
 * Shaping (non-work-conserving nodes, the shaping transactions of the paper):
 * an element (the item in its leaf, a reference above) may wait before it
 * enters its node; no Pop() sees it until then. Two things hold it:
 * - Push() may give each level a time before which its element does not enter.
 * - A node with a rate (SetRate(), a token bucket) holds the references to it
 *   in its parent: one enters once the bucket holds the bytes of its item.
 * An item goes up one level at a time: once its element has entered its node,
 * the element of the level above waits for its level's time, then for the
 * bucket of the node below, and enters. So a bucket sees the elements in the
 * order of the times at which they leave the node below, and it holds back no
 * other node. The root's rate shapes the output: Pop() gives out an item once
 * the root's bucket holds the item's bytes. Pop(now) and NextDequeueTime(now)
 * let the waiting elements in whose time has come. The times are the caller's
 * clock; with rates, nanoseconds. With times of 0 (or not after the time of the
 * push) and no rates, nothing waits.
 *
 * The queues of P4PifoTreeScheduler, one tree per port; ns-3 is
 * single-threaded, so there is no lock.
 *
 * @tparam T the item, such as std::unique_ptr<bm::Packet>; movable and
 *         default-constructible
 */
template <typename T>
class PifoTree
{
  public:
    /// A rank per level, [0] for the root
    using Ranks = std::array<uint64_t, PifoTreeShape::MAX_LEVELS>;
    /// A time per level, [0] for the root: before it, the element of that level
    /// does not enter its node
    using Times = std::array<uint64_t, PifoTreeShape::MAX_LEVELS>;

    /// NextDequeueTime() of an empty tree
    static constexpr uint64_t NEVER = UINT64_MAX;

    /**
     * @param shape the shape, parsed
     * @param capacity the items that the tree holds at most
     */
    PifoTree(const PifoTreeShape& shape, size_t capacity)
        : m_shape(shape),
          m_nodes(shape.GetNodes()),
          m_capacity(capacity)
    {
    }

    /**
     * @brief Give \p node a token bucket, in the shaper form of GCRA: it fills
     * at \p bitRate up to max(\p burst, the item's bytes), and an element that
     * it holds enters once the bucket holds the bytes of its item, which it
     * then takes. With \p burst 0, the elements are spaced by the bytes of the
     * one before at the rate (a leaky bucket); after an idle time, \p burst
     * bytes pass at once. For a node below the root, the elements are the
     * references to it in its parent; for the root, the items that Pop() gives
     * out. The bucket starts full; the times are nanoseconds.
     * @param node a node, below GetNodes() of the shape
     * @param bitRate the rate in bit/s; 0: no bucket
     * @param burst the bucket in bytes
     */
    void SetRate(uint32_t node, uint64_t bitRate, uint64_t burst)
    {
        m_nodes[node].rate = bitRate;
        m_nodes[node].burst = burst;
        m_nodes[node].due = 0;
    }

    /**
     * @param node a node, below GetNodes() of the shape
     * @param items the items that its subtree holds at most, the waiting ones too
     */
    void SetLimit(uint32_t node, size_t items)
    {
        m_nodes[node].limit = items;
    }

    /**
     * @brief Put \p item into leaf \p leaf
     * @param leaf the leaf, below GetLeaves() of the shape
     * @param ranks the rank of each level on the path; the levels below the
     *        leaf's do not count
     * @param item the item; moved from if it is queued, left alone if it is dropped
     * @param times the time of each level on the path before which its element
     *        does not enter its node (shaping); the levels below the leaf's do
     *        not count
     * @param now the time of the push
     * @param bytes the size of the item, which the buckets count
     * @return false if a node on the path holds its limit or the tree is full
     *         (drops that GetDrops() counts), or \p leaf does not exist (not
     *         counted). A waiting item counts against the limits and the
     *         capacity.
     */
    bool Push(uint32_t leaf,
              const Ranks& ranks,
              T& item,
              const Times& times = {},
              uint64_t now = 0,
              uint64_t bytes = 0)
    {
        if (leaf >= m_shape.GetLeaves())
        {
            return false;
        }
        Release(now);
        const uint32_t leafNode = m_shape.GetLeafNode(leaf);
        // The lowest node at its limit counts the drop
        for (int n = static_cast<int>(leafNode); n >= 0; n = Parent(n))
        {
            if (m_nodes[n].size >= m_nodes[n].limit)
            {
                m_nodes[n].limitDrops++;
                m_drops++;
                return false;
            }
        }
        if (m_size >= m_capacity)
        {
            m_drops++;
            return false;
        }
        for (int n = static_cast<int>(leafNode); n >= 0; n = Parent(n))
        {
            m_nodes[n].size++;
        }
        m_size++;
        Step step;
        step.node = leafNode;
        step.arrival = m_arrivals++;
        step.ranks = ranks;
        step.times = times;
        step.bytes = bytes;
        step.item = std::move(item);
        const uint64_t time = times[m_shape.GetNode(leafNode).depth];
        if (time > now)
        {
            Wait(std::move(step), time, false);
        }
        else
        {
            Enter(std::move(step), now);
        }
        return true;
    }

    /**
     * @brief Take the next item out of the tree, after letting the waiting
     * elements in whose time has come
     * @param item gets the item
     * @param leaf gets its leaf
     * @param popped gets the rank that each level on the path gave out, [0] for
     *        the root (above the leaf, not necessarily the item's own ranks);
     *        the levels below the leaf are left alone
     * @param now the time
     * @return false if the tree is empty, all its items wait (shaping), or the
     *         root's bucket does not hold the next item's bytes yet
     */
    bool Pop(T* item, uint32_t* leaf, Ranks* popped, uint64_t now = 0)
    {
        Release(now);
        NodeQueue& root = m_nodes[0];
        if (root.refs.empty() && root.items.empty())
        {
            return false;
        }
        if (root.rate > 0)
        {
            Wide due = 0;
            if (BucketTime(root, now, HeadBytes(), &due) > now)
            {
                return false;
            }
            root.due = due;
        }
        uint32_t node = 0;
        while (m_shape.GetNode(node).leaf < 0)
        {
            auto it = m_nodes[node].refs.begin();
            (*popped)[m_shape.GetNode(node).depth] = it->first.rank;
            uint32_t child = it->second;
            m_nodes[node].refs.erase(it);
            m_nodes[node].size--;
            node = child;
        }
        auto it = m_nodes[node].items.begin();
        (*popped)[m_shape.GetNode(node).depth] = it->first.rank;
        *item = std::move(it->second.item);
        m_nodes[node].items.erase(it);
        m_nodes[node].size--;
        *leaf = static_cast<uint32_t>(m_shape.GetNode(node).leaf);
        m_size--;
        return true;
    }

    /**
     * @param now the time
     * @return when Pop() can give out an item next: \p now if it can now; else
     *         the time the root gets its next element, or the root's bucket
     *         holds the next item's bytes; NEVER if the tree is empty. It is
     *         never late, but may be early (ask again then): an element that
     *         reaches a bucket below the root then may wait on, the root's
     *         bucket may hold the root's next element on, and with a burst at
     *         the root it is not after the next time any element waits for, as
     *         that element may change the next item.
     */
    uint64_t NextDequeueTime(uint64_t now)
    {
        Release(now);
        uint64_t next = m_bounds.empty() ? NEVER : m_bounds.begin()->rank;
        const NodeQueue& root = m_nodes[0];
        if (!root.refs.empty() || !root.items.empty())
        {
            Wide due = 0;
            next = std::min(next, root.rate > 0 ? BucketTime(root, now, HeadBytes(), &due) : now);
            // With a burst, the root's time depends on the next item's bytes,
            // and an element that enters a node on the way to that item, without
            // reaching the root, may make a smaller one the next
            if (root.rate > 0 && root.burst > 0 && !m_waiting.empty())
            {
                next = std::min(next, m_waiting.begin()->first.rank);
            }
        }
        return next;
    }

    /// @return the items in the tree, the waiting ones too
    size_t Size() const
    {
        return m_size;
    }

    /// @return the elements that wait to enter their node: of each item at
    ///         most one, the next on its way up (also of an item that left:
    ///         its element still goes up, as a reference to its node)
    size_t Waiting() const
    {
        return m_waiting.size();
    }

    /// @param leaf a leaf, below GetLeaves() of the shape
    /// @return the items in it, and those that wait to enter it
    size_t LeafSize(uint32_t leaf) const
    {
        return m_nodes[m_shape.GetLeafNode(leaf)].size;
    }

    /// @return the items that the tree holds at most
    size_t GetCapacity() const
    {
        return m_capacity;
    }

    /// Set the capacity; it drops nothing that is queued
    /// @param capacity the items that the tree holds at most
    void SetCapacity(size_t capacity)
    {
        m_capacity = capacity;
    }

    /// @return the items that Push() dropped because the tree was full or a
    ///         node held its limit
    uint64_t GetDrops() const
    {
        return m_drops;
    }

    /// @param node a node, below GetNodes() of the shape
    /// @return the items that Push() dropped because \p node held its limit
    uint64_t GetLimitDrops(uint32_t node) const
    {
        return m_nodes[node].limitDrops;
    }

    /**
     * @brief For tests: a leaf holds its items and those that wait to enter it;
     * a node holds the items of its children; for each child, the references
     * to it in the node's PIFO, those that wait to enter the node, and the
     * elements that wait to enter a node of the child's subtree are as many as
     * the child's subtree holds items; the node's PIFO holds no more references
     * to the child than the child's PIFO holds elements; the waiting elements
     * are filed right and the root holds Size() items
     * @param why gets what is wrong
     * @return false if something is wrong
     */
    bool CheckInvariant(std::string* why) const
    {
        const size_t nodes = m_nodes.size();
        std::vector<size_t> stepsAt(nodes, 0);
        std::map<std::pair<uint32_t, uint32_t>, size_t> refSteps; // (node, child)
        for (const auto& kv : m_waiting)
        {
            const Step& s = kv.second;
            stepsAt[s.node]++;
            if (m_shape.GetNode(s.node).leaf < 0)
            {
                refSteps[{s.node, s.child}]++;
            }
            if (kv.first.arrival != s.arrival || s.bound < kv.first.rank ||
                m_bounds.count(Key{s.bound, s.arrival}) != 1)
            {
                *why = "a waiting element of item " + std::to_string(s.arrival) + " is misfiled";
                return false;
            }
        }
        // Waiting elements by subtree; a parent comes before its children
        std::vector<size_t> stepsIn(stepsAt);
        std::vector<size_t> childItems(nodes, 0);
        for (size_t c = nodes; c-- > 1;)
        {
            const auto p = static_cast<size_t>(Parent(static_cast<int>(c)));
            stepsIn[p] += stepsIn[c];
            childItems[p] += m_nodes[c].size;
        }
        for (uint32_t n = 0; n < nodes; n++)
        {
            const NodeQueue& q = m_nodes[n];
            if (m_shape.GetNode(n).leaf >= 0)
            {
                if (!q.refs.empty() || q.size != q.items.size() + stepsAt[n])
                {
                    *why = "leaf " + m_shape.GetNode(n).name + " is inconsistent";
                    return false;
                }
                continue;
            }
            if (!q.items.empty() || q.size != childItems[n])
            {
                *why = "node " + m_shape.GetNode(n).name + " is inconsistent";
                return false;
            }
            std::map<uint32_t, size_t> inPifo;
            for (const auto& kv : q.refs)
            {
                inPifo[kv.second]++;
            }
            for (uint32_t c = 0; c < nodes; c++)
            {
                if (m_shape.GetNode(c).parent != static_cast<int>(n))
                {
                    continue;
                }
                const NodeQueue& child = m_nodes[c];
                const size_t childPifo = child.refs.size() + child.items.size();
                const size_t waiting = refSteps[{n, c}];
                if (inPifo[c] + waiting + stepsIn[c] != child.size || inPifo[c] > childPifo)
                {
                    *why = "node " + m_shape.GetNode(n).name + " holds " +
                           std::to_string(inPifo[c]) + " references to " + m_shape.GetNode(c).name +
                           " and " + std::to_string(waiting) + " wait, " +
                           std::to_string(stepsIn[c]) + " elements wait below; its subtree holds " +
                           std::to_string(child.size) + " items, " + std::to_string(childPifo) +
                           " elements in its PIFO";
                    return false;
                }
            }
        }
        if (m_nodes[0].size != m_size || m_bounds.size() != m_waiting.size())
        {
            *why = "the root holds " + std::to_string(m_nodes[0].size) + " items, not " +
                   std::to_string(m_size) + ", or " + std::to_string(m_bounds.size()) +
                   " bounds for " + std::to_string(m_waiting.size()) + " waiting elements";
            return false;
        }
        return true;
    }

  private:
    /// The time of the buckets: ns x bit/s (GCC and Clang)
    using Wide = __uint128_t;

    /// Bits per byte x nanoseconds per second: the time of a byte at 1 bit/s, in ns
    static constexpr uint64_t BYTE_NS = 8000000000;

    /// The order within a node: by rank, then by arrival (of the waiting
    /// elements: by their time, then by arrival)
    struct Key
    {
        uint64_t rank;    ///< the rank, or the time of a waiting element
        uint64_t arrival; ///< the place in the order of arrival

        /// @param o another key
        /// @return this one goes first
        bool operator<(const Key& o) const
        {
            return rank != o.rank ? rank < o.rank : arrival < o.arrival;
        }
    };

    /// An item in its leaf
    struct Entry
    {
        T item;         ///< the item
        uint64_t bytes; ///< its size
    };

    /// A node: its PIFO, its limit and its bucket
    struct NodeQueue
    {
        std::map<Key, uint32_t> refs; ///< inner node: references to its children
        std::map<Key, Entry> items;   ///< leaf: the items
        size_t size{0};               ///< the items in its subtree, the waiting ones too
        size_t limit{SIZE_MAX};       ///< the most items in its subtree
        uint64_t limitDrops{0};       ///< the items dropped for the limit
        uint64_t rate{0};             ///< the bucket's rate in bit/s; 0: none
        uint64_t burst{0};            ///< the bucket's size in bytes
        Wide due{0}; ///< GCRA's theoretical arrival time in ns x rate: the bucket is full then
    };

    /// The element of an item that waits to enter its node, with what the
    /// levels above need
    struct Step
    {
        uint32_t node{0};    ///< the node it enters
        uint32_t child{0};   ///< a reference: the child it names
        bool bucket{false};  ///< it still has to pass the bucket of the child
        uint64_t arrival{0}; ///< the item's place in the order of arrival
        uint64_t bound{0};   ///< not in the root before then
        Ranks ranks{};       ///< the item's ranks
        Times times{};       ///< the item's times
        uint64_t bytes{0};   ///< the item's size
        T item{};            ///< in a leaf: the item
    };

    /// @param n a node
    /// @return its parent, -1 for the root
    int Parent(int n) const
    {
        return m_shape.GetNode(static_cast<uint32_t>(n)).parent;
    }

    /**
     * @brief GCRA: when an element whose item has \p bytes, which reaches the
     * bucket of \p q at \p arrival, may pass
     * @param q the node
     * @param arrival the time it reaches the bucket
     * @param bytes the size of its item
     * @param due gets the bucket's state once it passed
     * @return the time, not before \p arrival
     */
    static uint64_t BucketTime(const NodeQueue& q, uint64_t arrival, uint64_t bytes, Wide* due)
    {
        if (q.rate == 0) // SetRate(node, 0) while elements waited for it
        {
            *due = q.due;
            return arrival;
        }
        const Wide start = static_cast<Wide>(arrival) * q.rate;
        *due = std::max(q.due, start) + static_cast<Wide>(bytes) * BYTE_NS;
        const Wide depth = static_cast<Wide>(std::max(q.burst, bytes)) * BYTE_NS;
        const Wide pass = *due > start + depth ? *due - depth : start;
        const Wide time = (pass + q.rate - 1) / q.rate;
        return time < NEVER ? static_cast<uint64_t>(time) : NEVER - 1;
    }

    /// Run the bucket of \p node for an element whose item has \p bytes and
    /// which reaches it at \p arrival
    /// @return when the element passes
    uint64_t Pass(uint32_t node, uint64_t arrival, uint64_t bytes)
    {
        Wide due = 0;
        const uint64_t time = BucketTime(m_nodes[node], arrival, bytes, &due);
        m_nodes[node].due = due;
        return time;
    }

    /// @return the size of the item that Pop() gives out next; the root holds
    ///         an element
    uint64_t HeadBytes() const
    {
        uint32_t node = 0;
        while (m_shape.GetNode(node).leaf < 0)
        {
            node = m_nodes[node].refs.begin()->second;
        }
        return m_nodes[node].items.begin()->second.bytes;
    }

    /// Let \p step wait until \p time, then pass the bucket of its child if
    /// \p bucket
    void Wait(Step&& step, uint64_t time, bool bucket)
    {
        step.bucket = bucket;
        // It reaches the root no earlier than the times of the levels above
        step.bound = time;
        for (uint32_t d = 0; d < m_shape.GetNode(step.node).depth; d++)
        {
            step.bound = std::max(step.bound, step.times[d]);
        }
        m_bounds.insert(Key{step.bound, step.arrival});
        const Key key{time, step.arrival};
        m_waiting.emplace(key, std::move(step));
    }

    /// \p step enters its node at \p now; the levels above follow as far as
    /// nothing holds them
    void Enter(Step&& step, uint64_t now)
    {
        while (true)
        {
            const PifoTreeShape::Node& info = m_shape.GetNode(step.node);
            NodeQueue& q = m_nodes[step.node];
            const Key key{step.ranks[info.depth], step.arrival};
            if (info.leaf >= 0)
            {
                q.items.emplace(key, Entry{std::move(step.item), step.bytes});
            }
            else
            {
                q.refs.emplace(key, step.child);
            }
            if (info.parent < 0)
            {
                return;
            }
            // The parent's reference to this node
            step.child = step.node;
            step.node = static_cast<uint32_t>(info.parent);
            const uint64_t time = step.times[info.depth - 1];
            const bool bucket = m_nodes[step.child].rate > 0;
            if (time > now)
            {
                Wait(std::move(step), time, bucket);
                return;
            }
            if (bucket)
            {
                const uint64_t pass = Pass(step.child, now, step.bytes);
                if (pass > now)
                {
                    Wait(std::move(step), pass, false);
                    return;
                }
            }
        }
    }

    /// Let the waiting elements whose time is not after \p now enter their
    /// nodes, in the order of their times
    void Release(uint64_t now)
    {
        while (!m_waiting.empty() && m_waiting.begin()->first.rank <= now)
        {
            auto it = m_waiting.begin();
            const uint64_t time = it->first.rank;
            Step step = std::move(it->second);
            m_bounds.erase(Key{step.bound, step.arrival});
            m_waiting.erase(it);
            if (step.bucket)
            {
                const uint64_t pass = Pass(step.child, time, step.bytes);
                if (pass > time)
                {
                    Wait(std::move(step), pass, false);
                    continue;
                }
            }
            Enter(std::move(step), time);
        }
    }

    PifoTreeShape m_shape;          ///< the shape
    std::vector<NodeQueue> m_nodes; ///< by node
    std::map<Key, Step> m_waiting;  ///< the waiting elements, by (time, arrival)
    std::set<Key> m_bounds;         ///< (bound, arrival) of the waiting elements
    size_t m_capacity;              ///< items at most
    size_t m_size{0};               ///< items in the tree
    uint64_t m_drops{0};            ///< items dropped: a full tree or a limit
    uint64_t m_arrivals{0};         ///< items pushed so far
};

} // namespace ns3

#endif /* P4_PIFO_TREE_H */
