/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

#ifndef P4_PIFO_SCHEDULER_H
#define P4_PIFO_SCHEDULER_H

#include "ns3/p4-pifo-queue.h"
#include "ns3/p4-queue-scheduler.h"

#include <memory>
#include <set>
#include <string>

namespace ns3
{

/**
 * \ingroup p4sim
 * \brief Programmable scheduling: one PIFO (push-in first-out queue,
 * Sivaraman et al., SIGCOMM 2016) per port, which sends the packet with the
 * smallest rank first, of equal ranks the one that came first.
 *
 * The P4 program computes the rank in the ingress and writes it into a field
 * of its user metadata, RankField (up to 64 bits, compared as an unsigned
 * number); the switch reads it when the packet enters its queue. Each PIFO
 * holds QueueBufferSize packets; set_queue_depth without a priority sets the
 * capacity of a port's PIFO or of all. A full PIFO drops by DropPolicy.
 * enq_qdepth and deq_qdepth count the packets of the port's PIFO, qid is 0;
 * the priority chooses no queue. set_queue_rate and set_queue_depth for one
 * priority do not apply: they are ignored with a warning and return an error.
 *
 * Choose it with QueueScheduler "ns3::P4PifoScheduler", or with its
 * attributes, "ns3::P4PifoScheduler[RankField=rank|DropPolicy=Arriving]".
 */
class P4PifoScheduler : public P4QueueScheduler
{
  public:
    /**
     * \brief Get the type ID.
     * \return the object TypeId
     */
    static TypeId GetTypeId();

    /// What a full PIFO drops (the DropPolicy attribute)
    enum DropPolicy
    {
        DROP_LARGEST_RANK, //!< the packet with the largest rank, the arriving one included
        DROP_ARRIVING,     //!< the arriving packet (tail drop)
    };

    void Configure(uint32_t switchId, size_t capacity, size_t nbPriorities) override;
    /// \return RankField
    std::vector<P4SchedulerField> GetInputFields() const override;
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

  private:
    /// Print once per command that \p command does not apply to PIFOs
    void WarnIgnored(const std::string& command);

    std::string m_rankField;                        ///< "RankField" attribute
    DropPolicy m_dropPolicy{DROP_LARGEST_RANK};     ///< "DropPolicy" attribute
    uint32_t m_switchId{0};                         ///< for messages
    std::unique_ptr<PifoQueues<PacketPtr>> m_pifos; ///< one PIFO per port
    std::set<std::string> m_warned;                 ///< the commands warned about
};

} // namespace ns3

#endif // P4_PIFO_SCHEDULER_H
