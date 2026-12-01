/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

#include "p4-pifo-scheduler.h"

#include "ns3/enum.h"
#include "ns3/log.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/string.h"

#include <iostream>

namespace ns3
{

NS_LOG_COMPONENT_DEFINE("P4PifoScheduler");

NS_OBJECT_ENSURE_REGISTERED(P4PifoScheduler);

TypeId
P4PifoScheduler::GetTypeId()
{
    static TypeId tid =
        TypeId("ns3::P4PifoScheduler")
            .SetParent<P4QueueScheduler>()
            .SetGroupName("P4sim")
            .AddConstructor<P4PifoScheduler>()
            .AddAttribute("RankField",
                          "The field of the P4 program's user metadata that holds the rank "
                          "of a packet, by its name (\"rank\" for meta.rank) or its full "
                          "name in the BMv2 JSON (\"metadata_t.rank\"); up to 64 bits, "
                          "compared as an unsigned number. Smaller ranks leave first.",
                          StringValue("rank"),
                          MakeStringAccessor(&P4PifoScheduler::m_rankField),
                          MakeStringChecker())
            .AddAttribute(
                "DropPolicy",
                "What a full PIFO (QueueBufferSize packets) drops. LargestRank: the "
                "packet with the largest rank, which may be the arriving one; of equal "
                "ranks, the one that came last. Arriving: the arriving packet (tail drop).",
                EnumValue(DROP_LARGEST_RANK),
                P4SIM_MAKE_ENUM_ACCESSOR(DropPolicy, &P4PifoScheduler::m_dropPolicy),
                MakeEnumChecker(DROP_LARGEST_RANK, "LargestRank", DROP_ARRIVING, "Arriving"));
    return tid;
}

void
P4PifoScheduler::Configure(uint32_t switchId, size_t capacity, size_t nbPriorities)
{
    NS_LOG_FUNCTION(this << switchId << capacity << nbPriorities);
    using Pifos = PifoQueues<PacketPtr>;
    m_switchId = switchId;
    m_pifos =
        std::make_unique<Pifos>(capacity,
                                m_dropPolicy == DROP_ARRIVING ? Pifos::DropPolicy::ARRIVING
                                                              : Pifos::DropPolicy::LARGEST_RANK);
}

std::vector<P4SchedulerField>
P4PifoScheduler::GetInputFields() const
{
    return {{"RankField", m_rankField}};
}

size_t
P4PifoScheduler::GetEnqueueDepth(uint32_t port, const P4QueueMetadata& /* meta */) const
{
    return m_pifos->Size(port);
}

bool
P4PifoScheduler::Enqueue(uint32_t port,
                         const P4QueueMetadata& meta,
                         PacketPtr& packet,
                         PacketPtr* pushedOut)
{
    uint64_t rank = meta.fields[0]; // RankField
    bool queued = m_pifos->Push(port, rank, packet, pushedOut);
    NS_LOG_DEBUG("Switch " << m_switchId << ", port " << port << ": rank " << rank
                           << (queued ? " queued" : " dropped")
                           << (*pushedOut ? ", a larger rank pushed out" : ""));
    return queued;
}

bool
P4PifoScheduler::Dequeue(uint32_t port, PacketPtr* packet, P4DequeueInfo* info)
{
    if (!m_pifos->Pop(port, packet))
    {
        return false;
    }
    info->queueId = 0;
    info->depth = m_pifos->Size(port);
    return true;
}

Time
P4PifoScheduler::GetNextDequeueTime(uint32_t port)
{
    return m_pifos->Size(port) > 0 ? Time(0) : Time::Max(); // no rate limits
}

size_t
P4PifoScheduler::GetSize(uint32_t port) const
{
    return m_pifos->Size(port);
}

uint64_t
P4PifoScheduler::GetDrops() const
{
    return m_pifos->GetTotalDrops();
}

int
P4PifoScheduler::SetCapacity(size_t /* port */, size_t /* priority */, size_t /* packets */)
{
    WarnIgnored("set_queue_depth for one priority");
    return 1;
}

int
P4PifoScheduler::SetPortCapacity(size_t port, size_t packets)
{
    m_pifos->SetCapacity(port, packets);
    return 0;
}

int
P4PifoScheduler::SetAllCapacities(size_t packets)
{
    m_pifos->SetCapacityForAll(packets);
    return 0;
}

int
P4PifoScheduler::SetRate(size_t /* port */, size_t /* priority */, uint64_t /* pps */)
{
    WarnIgnored("set_queue_rate");
    return 1;
}

int
P4PifoScheduler::SetPortRate(size_t /* port */, uint64_t /* pps */)
{
    WarnIgnored("set_queue_rate");
    return 1;
}

int
P4PifoScheduler::SetAllRates(uint64_t /* pps */)
{
    WarnIgnored("set_queue_rate");
    return 1;
}

size_t
P4PifoScheduler::GetCapacity(size_t port, size_t /* priority */) const
{
    return m_pifos->GetCapacity(port);
}

uint64_t
P4PifoScheduler::GetRate(size_t /* port */, size_t /* priority */) const
{
    return 0;
}

void
P4PifoScheduler::WarnIgnored(const std::string& command)
{
    if (m_warned.insert(command).second)
    {
        std::cerr << "P4sim warning: switch " << m_switchId << ": " << command
                  << " does not apply to P4PifoScheduler and is ignored (each port has one "
                     "PIFO, without a rate; set_queue_depth without a priority sets its "
                     "capacity)"
                  << std::endl;
    }
}

} // namespace ns3
