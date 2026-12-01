/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

#include "p4-queue-scheduler.h"

#include "ns3/abort.h"
#include "ns3/log.h"

namespace ns3
{

NS_LOG_COMPONENT_DEFINE("P4QueueScheduler");

NS_OBJECT_ENSURE_REGISTERED(P4QueueScheduler);
NS_OBJECT_ENSURE_REGISTERED(P4StrictPriorityScheduler);

TypeId
P4QueueScheduler::GetTypeId()
{
    static TypeId tid = TypeId("ns3::P4QueueScheduler").SetParent<Object>().SetGroupName("P4sim");
    return tid;
}

std::vector<P4SchedulerField>
P4QueueScheduler::GetInputFields() const
{
    return {};
}

std::vector<P4SchedulerField>
P4QueueScheduler::GetOutputFields() const
{
    return {};
}

TypeId
P4StrictPriorityScheduler::GetTypeId()
{
    static TypeId tid = TypeId("ns3::P4StrictPriorityScheduler")
                            .SetParent<P4QueueScheduler>()
                            .SetGroupName("P4sim")
                            .AddConstructor<P4StrictPriorityScheduler>();
    return tid;
}

void
P4StrictPriorityScheduler::Configure(uint32_t switchId, size_t capacity, size_t nbPriorities)
{
    NS_LOG_FUNCTION(this << switchId << capacity << nbPriorities);
    m_switchId = switchId;
    m_nbPriorities = nbPriorities;
    m_queues = std::make_unique<NSQueueingLogicPriRL<PacketPtr, OneWorker>>(1,
                                                                            capacity,
                                                                            OneWorker(),
                                                                            nbPriorities);
}

size_t
P4StrictPriorityScheduler::GetEnqueueDepth(uint32_t port, const P4QueueMetadata& meta) const
{
    return meta.priority < m_nbPriorities ? m_queues->size(port, meta.priority) : 0;
}

bool
P4StrictPriorityScheduler::Enqueue(uint32_t port,
                                   const P4QueueMetadata& meta,
                                   PacketPtr& packet,
                                   PacketPtr* /* pushedOut */)
{
    if (meta.priority >= m_nbPriorities)
    {
        NS_LOG_ERROR("Switch " << m_switchId << ": priority " << meta.priority
                               << " out of range, dropping packet");
        m_drops++;
        return false;
    }
    // As in BMv2's simple_switch, priority p goes to queue p, and the queue
    // with the highest index is served first: priority 7 is the highest.
    if (!m_queues->push_front(port, meta.priority, std::move(packet)))
    {
        // push_front() moves the packet only when it queues it
        NS_LOG_DEBUG("Switch " << m_switchId << ": queue " << meta.priority << " of port " << port
                               << " full, dropping packet");
        m_drops++;
        return false;
    }
    return true;
}

bool
P4StrictPriorityScheduler::Dequeue(uint32_t port, PacketPtr* packet, P4DequeueInfo* info)
{
    size_t priority = 0;
    m_queues->pop_back_for_port(port, &priority, packet);
    if (!*packet)
    {
        return false;
    }
    info->queueId = static_cast<uint32_t>(priority);
    info->depth = m_queues->size(port, priority);
    return true;
}

Time
P4StrictPriorityScheduler::GetNextDequeueTime(uint32_t port)
{
    return m_queues->get_next_tp_for_port(port);
}

size_t
P4StrictPriorityScheduler::GetSize(uint32_t port) const
{
    return m_queues->size(port);
}

uint64_t
P4StrictPriorityScheduler::GetDrops() const
{
    return m_drops;
}

int
P4StrictPriorityScheduler::SetCapacity(size_t port, size_t priority, size_t packets)
{
    m_queues->set_capacity(port, priority, packets);
    return 0;
}

int
P4StrictPriorityScheduler::SetPortCapacity(size_t port, size_t packets)
{
    m_queues->set_capacity(port, packets);
    return 0;
}

int
P4StrictPriorityScheduler::SetAllCapacities(size_t packets)
{
    m_queues->set_capacity_for_all(packets);
    return 0;
}

int
P4StrictPriorityScheduler::SetRate(size_t port, size_t priority, uint64_t pps)
{
    m_queues->set_rate(port, priority, pps);
    return 0;
}

int
P4StrictPriorityScheduler::SetPortRate(size_t port, uint64_t pps)
{
    m_queues->set_rate(port, pps);
    return 0;
}

int
P4StrictPriorityScheduler::SetAllRates(uint64_t pps)
{
    m_queues->set_rate_for_all(pps);
    return 0;
}

size_t
P4StrictPriorityScheduler::GetCapacity(size_t port, size_t priority) const
{
    return m_queues->get_capacity(port, priority);
}

uint64_t
P4StrictPriorityScheduler::GetRate(size_t port, size_t priority) const
{
    return m_queues->get_rate(port, priority);
}

} // namespace ns3
