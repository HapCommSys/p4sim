/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

#ifndef P4_QUEUE_SCHEDULER_H
#define P4_QUEUE_SCHEDULER_H

#include "ns3/nstime.h"
#include "ns3/object.h"
#include "ns3/p4-queue.h"

#include <array>
#include <bm/bm_sim/packet.h>
#include <memory>
#include <string>
#include <vector>

namespace ns3
{

/**
 * \ingroup p4sim
 * A field of the P4 program's user metadata that the switch reads or writes for
 * its queue scheduler (P4QueueScheduler::GetInputFields(), GetOutputFields())
 */
struct P4SchedulerField
{
    /// The scheduler's attribute that names the field ("RankField"), for messages
    std::string attribute;
    /// The field: its name ("rank" for meta.rank) or its full name in the BMv2
    /// JSON ("metadata_t.rank"); empty for none (an input then reads 0)
    std::string name;
};

/**
 * \ingroup p4sim
 * What the switch tells its queue scheduler about a packet that it queues: the
 * metadata that the P4 program wrote in the ingress
 */
struct P4QueueMetadata
{
    /// The most fields a scheduler may name for input, and for output
    static constexpr size_t MAX_FIELDS = 16;

    /// v1model: standard_metadata.priority. PSA: nbPriorities - 1 - the priority
    /// (intrinsic_metadata.priority, 0 without that field), the queue of a
    /// psa_switch with priority queues, which serves priority 0 first
    uint32_t priority{0};
    /// The switch's clock when the packet enters the queues: nanoseconds since
    /// the switch started, the clock of ingress_global_timestamp (v1model) and
    /// ingress_timestamp (PSA)
    uint64_t timestamp{0};
    /// The packet's length in bytes when it enters the queues: the frame as it
    /// entered the switch (v1model: standard_metadata.packet_length)
    uint32_t bytes{0};
    /// The values of the input fields (P4QueueScheduler::GetInputFields()), in
    /// their order; the rest are 0
    std::array<uint64_t, MAX_FIELDS> fields{};
};

/**
 * \ingroup p4sim
 * What a queue scheduler tells the switch about the packet that it dequeues;
 * the switch writes it into the packet's metadata before the egress
 */
struct P4DequeueInfo
{
    uint32_t queueId{0}; ///< the queue the packet comes from (qid)
    size_t depth{0};     ///< the packets left in that queue (deq_qdepth)
    /// The values of the output fields (P4QueueScheduler::GetOutputFields()), in
    /// their order
    std::array<uint64_t, P4QueueMetadata::MAX_FIELDS> fields{};
};

/**
 * \ingroup p4sim
 * \brief The output queues of a switch and the scheduler that picks the next
 * packet of a port.
 *
 * A packet that leaves the ingress pipeline goes into the queues of its egress
 * port (Enqueue()); when the port can take a packet, the switch asks for the
 * next one (Dequeue()), which then passes the egress pipeline. The queues hold
 * the packets until then and decide which one goes next and which one is
 * dropped when they are full. P4SwitchNetDevice's attribute "QueueScheduler"
 * chooses the scheduler of a v1model or PSA switch by its type (default:
 * P4StrictPriorityScheduler, the queues of BMv2's simple_switch, and of
 * psa_switch with priority queues).
 *
 * A new scheduler derives from this class and implements its functions; the
 * switch calls them from the simulation only, one port at a time. Its own
 * settings are attributes of its TypeId, given with its name:
 * "ns3::MyScheduler[Attribute=value|...]".
 */
class P4QueueScheduler : public Object
{
  public:
    /// A packet in the queues
    using PacketPtr = std::unique_ptr<bm::Packet>;

    /**
     * \brief Get the type ID.
     * \return the object TypeId
     */
    static TypeId GetTypeId();

    /**
     * \brief Set up the queues; the switch calls it once, before any other function
     * \param switchId the switch, for messages
     * \param capacity QueueBufferSize: the packets of each queue
     * \param nbPriorities the values of P4QueueMetadata::priority (8)
     */
    virtual void Configure(uint32_t switchId, size_t capacity, size_t nbPriorities) = 0;

    /**
     * \brief The fields of the P4 program's user metadata that the switch reads
     * into P4QueueMetadata::fields when a packet enters the queues, after the
     * ingress. The switch looks them up when it loads a program, and stops the
     * simulation if one is missing, ambiguous or wider than 64 bits.
     * \return at most P4QueueMetadata::MAX_FIELDS fields; none by default
     */
    virtual std::vector<P4SchedulerField> GetInputFields() const;

    /**
     * \brief The fields of the P4 program's user metadata that the switch writes
     * before the egress control (in PSA after the egress parser), with the values
     * of P4DequeueInfo::fields that Dequeue() gives (cut to the field's width).
     * Looked up as GetInputFields().
     * \return at most P4QueueMetadata::MAX_FIELDS fields; none by default
     */
    virtual std::vector<P4SchedulerField> GetOutputFields() const;

    /**
     * \brief The packets that a packet with \p meta finds in its queue (enq_qdepth);
     * the switch asks before Enqueue()
     * \param port the egress port
     * \param meta the packet's metadata
     * \return the number of packets
     */
    virtual size_t GetEnqueueDepth(uint32_t port, const P4QueueMetadata& meta) const = 0;

    /**
     * \brief Queue a packet for \p port
     * \param port the egress port
     * \param meta the packet's metadata
     * \param packet the packet: moved from if it is queued, left alone if it is dropped
     * \param pushedOut gets a queued packet that was dropped to make room, if any
     * \return true if \p packet is queued, false if it is dropped
     */
    virtual bool Enqueue(uint32_t port,
                         const P4QueueMetadata& meta,
                         PacketPtr& packet,
                         PacketPtr* pushedOut) = 0;

    /**
     * \brief Take the next packet of \p port that may leave now
     * \param port the egress port
     * \param packet gets the packet
     * \param info gets its queue, the packets left in it, and the values of the
     *        output fields (it comes with zeros)
     * \return false if no packet may leave now: none waits, or rate limits hold them
     */
    virtual bool Dequeue(uint32_t port, PacketPtr* packet, P4DequeueInfo* info) = 0;

    /**
     * \brief When the next packet of \p port may leave
     * \param port the egress port
     * \return a time not after now if one may leave now, Time::Max() if none waits
     */
    virtual Time GetNextDequeueTime(uint32_t port) = 0;

    /**
     * \brief The packets waiting for \p port
     * \param port the egress port
     * \return the number of packets
     */
    virtual size_t GetSize(uint32_t port) const = 0;

    /**
     * \brief The packets that Enqueue() dropped, arriving or pushed out
     * \return the number of packets, of all ports
     */
    virtual uint64_t GetDrops() const = 0;

    /// \name The commands set_queue_depth and set_queue_rate of simple_switch_CLI
    /// Each returns 0 if it applies, else an error (the switch's CLI ignores it).
    /// \{
    /**
     * \brief Set the capacity of one queue
     * \param port the egress port
     * \param priority the priority
     * \param packets the capacity
     * \return 0 if it applies
     */
    virtual int SetCapacity(size_t port, size_t priority, size_t packets) = 0;
    /**
     * \brief Set the capacity of the queues of a port
     * \param port the egress port
     * \param packets the capacity
     * \return 0 if it applies
     */
    virtual int SetPortCapacity(size_t port, size_t packets) = 0;
    /**
     * \brief Set the capacity of all queues
     * \param packets the capacity
     * \return 0 if it applies
     */
    virtual int SetAllCapacities(size_t packets) = 0;
    /**
     * \brief Set the rate of one queue
     * \param port the egress port
     * \param priority the priority
     * \param pps packets per second, 0 = no limit
     * \return 0 if it applies
     */
    virtual int SetRate(size_t port, size_t priority, uint64_t pps) = 0;
    /**
     * \brief Set the rate of the queues of a port
     * \param port the egress port
     * \param pps packets per second, 0 = no limit
     * \return 0 if it applies
     */
    virtual int SetPortRate(size_t port, uint64_t pps) = 0;
    /**
     * \brief Set the rate of all queues
     * \param pps packets per second, 0 = no limit
     * \return 0 if it applies
     */
    virtual int SetAllRates(uint64_t pps) = 0;
    /**
     * \brief The capacity of the queue that holds packets of \p priority for \p port
     * \param port the egress port
     * \param priority the priority
     * \return the capacity in packets
     */
    virtual size_t GetCapacity(size_t port, size_t priority) const = 0;
    /**
     * \brief The rate of the queue that holds packets of \p priority for \p port
     * \param port the egress port
     * \param priority the priority
     * \return packets per second, 0 = no limit
     */
    virtual uint64_t GetRate(size_t port, size_t priority) const = 0;
    /// \}
};

/**
 * \ingroup p4sim
 * \brief Strict priority, as BMv2's simple_switch: each port has one FIFO per
 * priority, of QueueBufferSize packets each, and sends from the highest
 * priority (the highest value) that has a packet allowed to leave. A full
 * queue drops the arriving packet. set_queue_rate limits a queue to a packet
 * rate; enq_qdepth, deq_qdepth and qid describe the packet's priority queue.
 * The default of P4SwitchNetDevice's "QueueScheduler".
 */
class P4StrictPriorityScheduler : public P4QueueScheduler
{
  public:
    /**
     * \brief Get the type ID.
     * \return the object TypeId
     */
    static TypeId GetTypeId();

    void Configure(uint32_t switchId, size_t capacity, size_t nbPriorities) override;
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
    /// The queues have one worker: the simulation
    struct OneWorker
    {
        /// \return the worker of any port: 0
        size_t operator()(size_t) const
        {
            return 0;
        }
    };

    /// The queues, from BMv2's queueing logic with priorities and rates
    std::unique_ptr<NSQueueingLogicPriRL<PacketPtr, OneWorker>> m_queues;
    size_t m_nbPriorities{0}; ///< priorities per port
    uint32_t m_switchId{0};   ///< for messages
    uint64_t m_drops{0};      ///< packets that Enqueue() dropped
};

} // namespace ns3

#endif // P4_QUEUE_SCHEDULER_H
