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
 * above a leaf give out may belong to other items (Pop() reports them). A node
 * holds as many references to a child as the child's subtree holds items.
 * A full tree (capacity items) drops the arriving item.
 *
 * Shaping (non-work-conserving nodes, the shaping transactions of the paper):
 * Push() may give each level a time before which its element (the item in its
 * leaf, a reference above) does not enter its node. The element waits until
 * then, and no Pop() sees it; an element cannot enter before the one below it,
 * so the element of a level enters at the latest of the times from the leaf up
 * to that level. Pop(now) and NextDequeueTime(now) let the waiting elements in
 * whose time has come. The times are the caller's clock; with times of 0 (or
 * not after the time of the push) nothing waits.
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
     * @brief Put \p item into leaf \p leaf
     * @param leaf the leaf, below GetLeaves() of the shape
     * @param ranks the rank of each level on the path; the levels below the
     *        leaf's do not count
     * @param item the item; moved from if it is queued, left alone if it is dropped
     * @param times the time of each level on the path before which its element
     *        does not enter its node (shaping); the levels below the leaf's do
     *        not count
     * @param now the time of the push
     * @return false if the tree is full (a drop that GetDrops() counts) or
     *         \p leaf does not exist (not counted). A waiting item counts
     *         against the capacity.
     */
    bool Push(uint32_t leaf, const Ranks& ranks, T& item, const Times& times = {}, uint64_t now = 0)
    {
        if (leaf >= m_shape.GetLeaves())
        {
            return false;
        }
        if (m_size >= m_capacity)
        {
            m_drops++;
            return false;
        }
        uint64_t arrival = m_arrivals++;
        uint32_t node = m_shape.GetLeafNode(leaf);
        uint32_t depth = m_shape.GetNode(node).depth;
        uint64_t entry = std::max(now, times[depth]);
        Key key{ranks[depth], arrival};
        if (entry > now)
        {
            m_nodes[node].waitingItems.emplace(Key{entry, arrival},
                                               std::make_pair(key, std::move(item)));
            m_waiting++;
        }
        else
        {
            m_nodes[node].items.emplace(key, std::move(item));
        }
        m_nodes[node].size++;
        for (int parent = m_shape.GetNode(node).parent; parent >= 0;
             node = static_cast<uint32_t>(parent), parent = m_shape.GetNode(node).parent)
        {
            depth = m_shape.GetNode(parent).depth;
            entry = std::max(entry, times[depth]);
            key = Key{ranks[depth], arrival};
            if (entry > now)
            {
                m_nodes[parent].waitingRefs.emplace(Key{entry, arrival}, std::make_pair(key, node));
                m_waiting++;
            }
            else
            {
                m_nodes[parent].refs.emplace(key, node);
            }
            m_nodes[parent].size++;
        }
        m_size++;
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
     * @return false if the tree is empty, or all its items wait (shaping)
     */
    bool Pop(T* item, uint32_t* leaf, Ranks* popped, uint64_t now = 0)
    {
        Release(now);
        if (m_nodes[0].refs.empty() && m_nodes[0].items.empty())
        {
            return false;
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
        *item = std::move(it->second);
        m_nodes[node].items.erase(it);
        m_nodes[node].size--;
        *leaf = static_cast<uint32_t>(m_shape.GetNode(node).leaf);
        m_size--;
        return true;
    }

    /**
     * @param now the time
     * @return when Pop() can give out an item next: \p now if it can now, the
     *         time the root gets its next element if all items wait, NEVER if
     *         the tree is empty
     */
    uint64_t NextDequeueTime(uint64_t now)
    {
        Release(now);
        const NodeQueue& root = m_nodes[0];
        if (!root.refs.empty() || !root.items.empty())
        {
            return now;
        }
        if (!root.waitingRefs.empty())
        {
            return root.waitingRefs.begin()->first.rank;
        }
        if (!root.waitingItems.empty())
        {
            return root.waitingItems.begin()->first.rank;
        }
        return NEVER;
    }

    /// @return the items in the tree, the waiting ones too
    size_t Size() const
    {
        return m_size;
    }

    /// @return the elements (items and references) that wait to enter their node
    size_t Waiting() const
    {
        return m_waiting;
    }

    /// @param leaf a leaf, below GetLeaves() of the shape
    /// @return the items in it, and those that wait to enter it
    size_t LeafSize(uint32_t leaf) const
    {
        const NodeQueue& q = m_nodes[m_shape.GetLeafNode(leaf)];
        return q.items.size() + q.waitingItems.size();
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

    /// @return the items that Push() dropped because the tree was full
    uint64_t GetDrops() const
    {
        return m_drops;
    }

    /**
     * @brief For tests: every node holds as many references to a child, waiting
     * ones included, as the child's subtree holds items; it holds no more
     * references to a child in its PIFO than the child holds elements in its
     * own; the leaves hold Size() items; Waiting() counts the waiting elements
     * @param why gets what is wrong
     * @return false if something is wrong
     */
    bool CheckInvariant(std::string* why) const
    {
        size_t items = 0;
        size_t waiting = 0;
        for (uint32_t n = 0; n < m_nodes.size(); n++)
        {
            const NodeQueue& q = m_nodes[n];
            waiting += q.waitingRefs.size() + q.waitingItems.size();
            if (m_shape.GetNode(n).leaf >= 0)
            {
                items += q.items.size() + q.waitingItems.size();
                if (!q.refs.empty() || !q.waitingRefs.empty() ||
                    q.size != q.items.size() + q.waitingItems.size())
                {
                    *why = "leaf " + m_shape.GetNode(n).name + " is inconsistent";
                    return false;
                }
                continue;
            }
            if (!q.items.empty() || !q.waitingItems.empty() ||
                q.size != q.refs.size() + q.waitingRefs.size())
            {
                *why = "node " + m_shape.GetNode(n).name + " is inconsistent";
                return false;
            }
            std::map<uint32_t, size_t> inPifo;
            std::map<uint32_t, size_t> all;
            for (const auto& kv : q.refs)
            {
                inPifo[kv.second]++;
                all[kv.second]++;
            }
            for (const auto& kv : q.waitingRefs)
            {
                all[kv.second.second]++;
            }
            for (uint32_t c = 0; c < m_nodes.size(); c++)
            {
                if (m_shape.GetNode(c).parent != static_cast<int>(n))
                {
                    continue;
                }
                const NodeQueue& child = m_nodes[c];
                size_t childPifo = child.refs.size() + child.items.size();
                if (all[c] != child.size || inPifo[c] > childPifo)
                {
                    *why = "node " + m_shape.GetNode(n).name + " holds " +
                           std::to_string(inPifo[c]) + " references to " + m_shape.GetNode(c).name +
                           " (" + std::to_string(all[c]) +
                           " with the waiting ones), whose subtree holds " +
                           std::to_string(child.size) + " items, " + std::to_string(childPifo) +
                           " of them in its PIFO";
                    return false;
                }
            }
        }
        if (items != m_size || waiting != m_waiting)
        {
            *why = "the leaves hold " + std::to_string(items) + " items, not " +
                   std::to_string(m_size) + ", or " + std::to_string(waiting) +
                   " elements wait, not " + std::to_string(m_waiting);
            return false;
        }
        return true;
    }

  private:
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

    /// The PIFO of a node, and the elements that wait to enter it, by (time, arrival)
    struct NodeQueue
    {
        std::map<Key, uint32_t> refs; ///< inner node: references to its children
        std::map<Key, T> items;       ///< leaf: the items
        /// Inner node: waiting references, with their key in the PIFO
        std::map<Key, std::pair<Key, uint32_t>> waitingRefs;
        /// Leaf: waiting items, with their key in the PIFO
        std::map<Key, std::pair<Key, T>> waitingItems;
        size_t size{0}; ///< the items in its subtree, the waiting ones too
    };

    /// Let the waiting elements whose time is not after \p now enter their nodes
    void Release(uint64_t now)
    {
        for (NodeQueue& q : m_nodes)
        {
            if (m_waiting == 0)
            {
                return;
            }
            while (!q.waitingRefs.empty() && q.waitingRefs.begin()->first.rank <= now)
            {
                auto it = q.waitingRefs.begin();
                q.refs.emplace(it->second.first, it->second.second);
                q.waitingRefs.erase(it);
                m_waiting--;
            }
            while (!q.waitingItems.empty() && q.waitingItems.begin()->first.rank <= now)
            {
                auto it = q.waitingItems.begin();
                q.items.emplace(it->second.first, std::move(it->second.second));
                q.waitingItems.erase(it);
                m_waiting--;
            }
        }
    }

    PifoTreeShape m_shape;          ///< the shape
    std::vector<NodeQueue> m_nodes; ///< by node
    size_t m_capacity;              ///< items at most
    size_t m_size{0};               ///< items in the tree
    size_t m_waiting{0};            ///< elements waiting to enter their node
    uint64_t m_drops{0};            ///< items dropped because the tree was full
    uint64_t m_arrivals{0};         ///< items pushed so far
};

} // namespace ns3

#endif /* P4_PIFO_TREE_H */
