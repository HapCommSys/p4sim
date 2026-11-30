/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

#ifndef P4_PIFO_QUEUE_H
#define P4_PIFO_QUEUE_H

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <set>
#include <unordered_map>
#include <utility>

namespace ns3
{

/**
 * @brief The output queues of a switch as PIFOs (push-in first-out queues,
 * Sivaraman et al., SIGCOMM 2016), one per port.
 *
 * Each item comes with a rank. A PIFO always gives out the item with the
 * smallest rank, and of items with the same rank the one that came first. A
 * full PIFO drops by its policy: the item with the largest rank, which may be
 * the arriving one (LARGEST_RANK), or the arriving one (ARRIVING, tail drop).
 * Used by P4CoreV1model with the QueueScheduler Pifo; ns-3 is single-threaded,
 * so there is no lock.
 *
 * @tparam T the item, such as std::unique_ptr<bm::Packet>; movable and
 *         default-constructible
 */
template <typename T>
class PifoQueues
{
  public:
    /// What a full PIFO drops
    enum class DropPolicy
    {
        LARGEST_RANK, ///< the item with the largest rank, the arriving one included
        ARRIVING,     ///< the arriving item (tail drop)
    };

    /**
     * @param capacity the capacity of each PIFO, in items
     * @param policy what a full PIFO drops
     */
    PifoQueues(size_t capacity, DropPolicy policy)
        : m_capacity(capacity),
          m_policy(policy)
    {
    }

    /**
     * @brief Put \p item with \p rank into the PIFO of \p port
     *
     * If the PIFO is full, LARGEST_RANK drops the arriving item if no queued
     * item has a larger rank (of equal ranks, the arriving one came last), and
     * otherwise the queued item with the largest rank (of those, the one that
     * came last), which goes to \p pushedOut.
     *
     * @param port the port
     * @param rank the rank; smaller ranks leave first
     * @param item the item; moved from if it is queued, left alone if it is dropped
     * @param pushedOut gets the queued item that the arriving one replaced, if any
     * @return true if \p item is queued, false if it is dropped
     */
    bool Push(size_t port, uint64_t rank, T& item, T* pushedOut)
    {
        Port& p = GetPort(port);
        if (p.entries.size() >= p.capacity)
        {
            p.drops++;
            if (p.capacity == 0 || m_policy == DropPolicy::ARRIVING)
            {
                return false;
            }
            auto largest = std::prev(p.entries.end());
            if (rank >= largest->rank)
            {
                return false;
            }
            auto node = p.entries.extract(largest);
            *pushedOut = std::move(node.value().item);
        }
        p.entries.insert(Entry{rank, m_arrivals++, std::move(item)});
        return true;
    }

    /**
     * @brief Take the item with the smallest rank from the PIFO of \p port
     * @param port the port
     * @param item gets the item
     * @param rank gets its rank, if not null
     * @return false if the PIFO is empty
     */
    bool Pop(size_t port, T* item, uint64_t* rank = nullptr)
    {
        auto it = m_ports.find(port);
        if (it == m_ports.end() || it->second.entries.empty())
        {
            return false;
        }
        auto node = it->second.entries.extract(it->second.entries.begin());
        if (rank)
        {
            *rank = node.value().rank;
        }
        *item = std::move(node.value().item);
        return true;
    }

    /// The items in the PIFO of \p port
    size_t Size(size_t port) const
    {
        auto it = m_ports.find(port);
        return it == m_ports.end() ? 0 : it->second.entries.size();
    }

    /// The capacity of the PIFO of \p port (of a port not used yet: the default)
    size_t GetCapacity(size_t port) const
    {
        auto it = m_ports.find(port);
        return it == m_ports.end() ? m_capacity : it->second.capacity;
    }

    /// Set the capacity of the PIFO of \p port; it drops nothing that is queued
    void SetCapacity(size_t port, size_t capacity)
    {
        GetPort(port).capacity = capacity;
    }

    /// Set the capacity of every PIFO, also of those not used yet
    void SetCapacityForAll(size_t capacity)
    {
        m_capacity = capacity;
        for (auto& kv : m_ports)
        {
            kv.second.capacity = capacity;
        }
    }

    /// The items that the PIFO of \p port dropped, arriving or pushed out
    uint64_t GetDrops(size_t port) const
    {
        auto it = m_ports.find(port);
        return it == m_ports.end() ? 0 : it->second.drops;
    }

    /// The items that all PIFOs dropped
    uint64_t GetTotalDrops() const
    {
        uint64_t total = 0;
        for (const auto& kv : m_ports)
        {
            total += kv.second.drops;
        }
        return total;
    }

  private:
    /// An item in a PIFO
    struct Entry
    {
        uint64_t rank;    ///< its rank
        uint64_t arrival; ///< its place in the order of arrival (ties of rank)
        T item;           ///< the item

        bool operator<(const Entry& other) const
        {
            return rank != other.rank ? rank < other.rank : arrival < other.arrival;
        }
    };

    /// The PIFO of a port
    struct Port
    {
        std::set<Entry> entries; ///< by rank, then by arrival
        size_t capacity;         ///< in items
        uint64_t drops{0};       ///< items dropped
    };

    Port& GetPort(size_t port)
    {
        auto it = m_ports.find(port);
        if (it == m_ports.end())
        {
            it = m_ports.emplace(port, Port{{}, m_capacity, 0}).first;
        }
        return it->second;
    }

    std::unordered_map<size_t, Port> m_ports; ///< the PIFOs, by port
    size_t m_capacity;                        ///< the capacity of a new PIFO
    DropPolicy m_policy;                      ///< what a full PIFO drops
    uint64_t m_arrivals{0};                   ///< items pushed so far
};

} // namespace ns3

#endif /* P4_PIFO_QUEUE_H */
