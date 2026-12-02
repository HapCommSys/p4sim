/* Copyright 2013-present Barefoot Networks, Inc.
 * Copyright 2021 VMware, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Authors: Antonin Bas <antonin@barefootnetworks.com>
 * Modified: Mingyu Ma <mingyu.ma@tu-dresden.de>
 *           Vineet Goel <vineetgoel692@gmail.com>
 */

#include "ns3/p4-core-v1model.h"

#include "p4-switch-net-device.h"

#include "ns3/boolean.h"
#include "ns3/data-rate.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/primitives-v1model.h"
#include "ns3/register-access-v1model.h"
#include "ns3/simulator.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/uinteger.h"

#include <cstdint>
#include <fstream> // tracing info to file
#include <iterator>
#include <json/json.h>
#include <sstream>
#include <utility>
#include <vector>

NS_LOG_COMPONENT_DEFINE("P4CoreV1model");

namespace ns3
{

namespace
{

struct hash_ex_v1model
{
    uint32_t operator()(const char* buf, size_t s) const
    {
        const uint32_t p = 16777619;
        uint32_t hash = 2166136261;

        for (size_t i = 0; i < s; i++)
            hash = (hash ^ buf[i]) * p;

        hash += hash << 13;
        hash ^= hash >> 7;
        hash += hash << 3;
        hash ^= hash >> 17;
        hash += hash << 5;
        return static_cast<uint32_t>(hash);
    }
};

struct bmv2_hash_v1model
{
    uint64_t operator()(const char* buf, size_t s) const
    {
        return bm::hash::xxh64(buf, s);
    }
};

} // namespace

// if REGISTER_HASH calls placed in the anonymous namespace, some compiler can
// give an unused variable warning
REGISTER_HASH(hash_ex_v1model);
REGISTER_HASH(bmv2_hash_v1model);

extern int import_primitives();

// ---------------------------------------------------------------------------
// bm::Packet payload wrapper for the Traffic Manager.
//
// The Traffic Manager carries opaque, move-only TmPayload objects and never
// inspects them (preserving the packet-format boundary).  BmPacketPayload is
// the concrete payload used by the real switch core: it owns the bm::Packet
// while it sits in the VOQ / egress queues.  TmTransmit() downcasts back to
// recover the bm::Packet when the packet is serialised onto the wire.
// ---------------------------------------------------------------------------
class BmPacketPayload : public TmPayload
{
  public:
    explicit BmPacketPayload(std::unique_ptr<bm::Packet> pkt)
        : m_packet(std::move(pkt))
    {
    }

    std::unique_ptr<bm::Packet> m_packet;
};

P4CoreV1model::P4CoreV1model(P4SwitchNetDevice* net_device,
                             bool enable_swap,
                             uint64_t packet_rate,
                             size_t input_buffer_size_low,
                             size_t input_buffer_size_high,
                             size_t queue_buffer_size,
                             size_t nb_queues_per_port)
    : P4SwitchCore(net_device, enable_swap),
      m_packetId(0),
      m_switchRate(packet_rate),
      m_nbQueuesPerPort(nb_queues_per_port),
      // InputBuffer takes the capacity of the resubmit/recirculate queue first,
      // then that of the queue for normal packets
      input_buffer(std::make_unique<InputBuffer>(input_buffer_size_high, input_buffer_size_low)),
      m_queueBufferSize(queue_buffer_size)
{
    // The output queues of simple_switch until SetQueueScheduler() replaces them
    SetQueueScheduler(CreateObject<P4StrictPriorityScheduler>());

    // configure for the switch v1model
    m_thriftCommand = "simple_switch_CLI"; // default thrift command for v1model
    m_enableQueueingMetadata = true;       // enable queueing metadata for v1model

    m_pre = std::make_shared<bm::McSimplePreLAG>();
    add_component<bm::McSimplePreLAG>(m_pre);

    add_required_field("standard_metadata", "ingress_port");
    add_required_field("standard_metadata", "packet_length");
    add_required_field("standard_metadata", "instance_type");
    add_required_field("standard_metadata", "egress_spec");
    add_required_field("standard_metadata", "egress_port");

    force_arith_header("standard_metadata");
    force_arith_header("queueing_metadata");
    force_arith_header("intrinsic_metadata");

    CalculateScheduleTime(); // calculate the time interval for processing one
                             // packet
}

P4CoreV1model::~P4CoreV1model()
{
    NS_LOG_FUNCTION(this << " Destructing P4CoreV1model...");

    // Cancel any pending egress-completion events first: they bind this core and
    // would otherwise fire on a partially destroyed object during mid-simulation
    // teardown.  (The TM's own events are cancelled by Dispose() below.)
    for (auto& kv : m_pendingTxDone)
    {
        Simulator::Cancel(kv.second);
    }
    m_pendingTxDone.clear();

    // Dispose the Traffic Manager first: this cancels its pending fabric/egress
    // events and clears its transmit callback (which captures this core), so no
    // scheduled TM event can fire on a partially destroyed core.
    if (m_trafficManager)
    {
        m_trafficManager->Dispose();
        m_trafficManager = nullptr;
    }

    // BMv2 pushes a sentinel into each buffer to stop its worker threads. In
    // ns-3 there are no such threads, and a push into a full queue would wait
    // or retry forever. ~P4SwitchCore() cancels a pending ServeIngress().
    // Cancel the pending per-port events, which also point to this core: a
    // dequeue, and the end of a transmission that the device refused.
    for (auto& kv : m_portTxState)
    {
        Simulator::Cancel(kv.second.pendingEvent);
        Simulator::Cancel(kv.second.txCompleteEvent);
        Simulator::Cancel(kv.second.bufferEvent);
    }

    NS_LOG_INFO("P4CoreV1model destroyed successfully.");
}

void
P4CoreV1model::start_and_return_()
{
    NS_LOG_FUNCTION("Switch ID: " << m_p4SwitchId << " start");
    CheckQueueingMetadata();
    ResolveSchedulerFields();
    m_started = true;

    // Event-driven scheduler: no periodic polling timer is started here.
    // Dequeue events will be scheduled on-demand by ScheduleEgressIfNeeded()
    // (called from Enqueue()) and by PortTxComplete() after each transmission.

    NS_LOG_DEBUG("Switch ID: " << m_p4SwitchId << " using event-driven egress scheduler"
                               << " (SwitchRate = " << m_switchRate << " pps, 0 = no limit"
                               << ", link rate = " << m_linkRateBps << " bps)");

    // Construct the VOQ + fabric Traffic Manager now that the ports and link
    // rate are known.  Opt-in only; the output queues are unaffected.
    if (m_enableVoqFabric)
    {
        uint32_t nPorts = m_switchNetDevice ? m_switchNetDevice->GetNPorts() : 0u;
        if (nPorts == 0)
        {
            NS_LOG_WARN("Switch ID: " << m_p4SwitchId
                                      << " EnableVoqFabric set but no ports attached; "
                                         "VOQ path stays disabled");
            m_enableVoqFabric = false;
        }
        else
        {
            m_trafficManager = CreateObject<P4TrafficManager>();
            m_trafficManager->SetAttribute("EventDriven", BooleanValue(true));
            // Completion-driven egress: the TM selects the next frame, but the
            // channel/PHY decides when it has finished serialising and signals
            // back via TmNotifyTxDone() -> NotifyEgressTxComplete().
            m_trafficManager->SetAttribute("EgressCompletionDriven", BooleanValue(true));
            m_trafficManager->SetAttribute("NumPorts", UintegerValue(nPorts));
            m_trafficManager->SetAttribute("PortRate", DataRateValue(DataRate(m_linkRateBps)));
            m_trafficManager->SetTransmitCallback(
                [this](uint32_t outPort, uint8_t priority, std::unique_ptr<TmPayload> payload) {
                    this->TmTransmit(outPort, priority, std::move(payload));
                });
            NS_LOG_INFO("Switch ID: " << m_p4SwitchId << " VOQ + fabric Traffic Manager enabled ("
                                      << nPorts << " ports, port rate = " << m_linkRateBps
                                      << " bps)");
        }
    }
}

void
P4CoreV1model::swap_notify_()
{
    NS_LOG_FUNCTION("p4_switch has been notified of a config swap");
    CheckQueueingMetadata();
}

void
P4CoreV1model::ProgramSwapped()
{
    ResolveSchedulerFields(); // the new program may name them differently
    m_program.found = false;  // and has other objects and another PHV
}

void
P4CoreV1model::reset_target_state_()
{
    NS_LOG_DEBUG("Resetting simple_switch target-specific state");
    get_component<bm::McSimplePreLAG>()->reset_state();
}

// ---------------------------------------------------------------------------
// Event-driven scheduler implementation
// ---------------------------------------------------------------------------

void
P4CoreV1model::ScheduleEgressIfNeeded(uint32_t port)
{
    NS_LOG_FUNCTION(this << port);

    auto& pstate = m_portTxState[port];

    // If the port can take no packet (it is sending and its transfer buffer is
    // full), do nothing: PortTxComplete() calls this again when the link is free.
    if (!PortCanTakePacket(port, TransmitterFree(port)))
    {
        NS_LOG_DEBUG("Port " << port << " busy (awaiting PhyTxEnd) – deferring to PortTxComplete");
        return;
    }

    // If a dequeue event is already pending for this port, cancel it and
    // reschedule so we always use the tightest eligible time.
    if (P4simIsPending(pstate.pendingEvent))
    {
        NS_LOG_DEBUG("Port " << port
                             << ": cancelling stale pending dequeue event and rescheduling");
        Simulator::Cancel(pstate.pendingEvent);
        pstate.pendingEvent = EventId();
    }

    // Ask the queue what the earliest eligible dequeue time is.
    // get_next_tp_all_ports() returns Time(0) if a packet is already eligible,
    // a future Time if all packets are rate-limited, or Time::Max() if all
    // queues are empty.
    Time now = Simulator::Now();
    Time nextEligible = m_queueScheduler->GetNextDequeueTime(port);

    if (nextEligible == Time::Max())
    {
        // Port queue is empty; nothing to schedule.
        NS_LOG_DEBUG("Port " << port << ": queue empty, not scheduling dequeue");
        return;
    }

    Time delay = (nextEligible > now) ? (nextEligible - now) : Time(0);

    NS_LOG_DEBUG("Port " << port << ": scheduling EventDrivenEgressDequeue in "
                         << delay.GetNanoSeconds() << " ns (at " << (now + delay).GetNanoSeconds()
                         << " ns)");

    pstate.pendingEvent =
        Simulator::Schedule(delay, &P4CoreV1model::EventDrivenEgressDequeue, this, port);
}

void
P4CoreV1model::EventDrivenEgressDequeue(uint32_t port)
{
    NS_LOG_FUNCTION(this << port);

    auto& pstate = m_portTxState[port];
    // Clear the pending event handle – we are now executing it.
    pstate.pendingEvent = EventId();

    if (!PortCanTakePacket(port, TransmitterFree(port)))
    {
        // A frame is still being serialised on this port and its transfer
        // buffer is full. The device calls PortTxComplete() when it is done,
        // which retries the dequeue.
        NS_LOG_DEBUG("Port " << port << " still busy – PortTxComplete will retry");
        return;
    }

    // The queue scheduler picks the next packet of this port that may leave now
    std::unique_ptr<bm::Packet> bm_packet;
    size_t out_port = static_cast<size_t>(port);
    P4DequeueInfo info; // its queue, the packets left there, the output fields

    if (!m_queueScheduler->Dequeue(port, &bm_packet, &info))
    {
        NS_LOG_DEBUG("Port " << port << ": no eligible packet right now (rate-limited)");
        // Reschedule at the exact moment this port's next packet becomes eligible.
        Time now = Simulator::Now();
        Time nextEligible = m_queueScheduler->GetNextDequeueTime(port);
        if (nextEligible != Time::Max() && nextEligible > now)
        {
            Time delay = nextEligible - now;
            NS_LOG_DEBUG("Port " << port << ": rescheduling dequeue in " << delay.GetNanoSeconds()
                                 << " ns");
            pstate.pendingEvent =
                Simulator::Schedule(delay, &P4CoreV1model::EventDrivenEgressDequeue, this, port);
        }
        return;
    }

    // ---- Run the egress pipeline on the dequeued packet ----
    NS_LOG_FUNCTION("Egress processing for the packet (event-driven)");
    bm::PHV* phv = bm_packet->get_phv();
    const ProgramObjects& p = Program(phv);
    bm::Pipeline* egress_mau = p.egress;
    bm::Deparser* deparser = p.deparser;

    if (p.egressTimestamp.Exists())
    {
        p.egressTimestamp.In(phv).set(GetTimeStamp());
    }

    if (m_enableQueueingMetadata)
    {
        uint64_t enq_timestamp = p.enqTimestamp.In(phv).get<uint64_t>();
        p.deqTimedelta.In(phv).set(GetTimeStamp() - enq_timestamp);

        // With strict priority, the queue is the packet's priority, as in simple_switch
        p.deqQdepth.In(phv).set(info.depth);
        if (p.qid.Exists())
        {
            p.qid.In(phv).set(info.queueId);
        }
    }
    // What the scheduler tells the egress (GetOutputFields())
    for (size_t i = 0; i < p.outputFields.size(); i++)
    {
        if (p.outputFields[i].Exists())
        {
            p.outputFields[i].In(phv).set(info.fields[i]);
        }
    }

    p.egressPort.In(phv).set(out_port);

    bm::Field& f_egress_spec = p.egressSpec.In(phv);
    f_egress_spec.set(0);

    p.packetLength.In(phv).set(bm_packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX));

    egress_mau->apply(bm_packet.get());

    // EGRESS CLONING
    auto clone_mirror_session_id = RegisterAccess::get_clone_mirror_session_id(bm_packet.get());
    auto clone_field_list = RegisterAccess::get_clone_field_list(bm_packet.get());
    if (clone_mirror_session_id)
    {
        NS_LOG_DEBUG("Cloning packet at egress, Packet ID: " << bm_packet->get_packet_id());
        RegisterAccess::set_clone_mirror_session_id(bm_packet.get(), 0);
        RegisterAccess::set_clone_field_list(bm_packet.get(), 0);
        MirroringSessionConfig config;
        clone_mirror_session_id &= RegisterAccess::MIRROR_SESSION_ID_MASK;
        bool is_session_configured =
            GetMirroringSession(static_cast<int>(clone_mirror_session_id), &config);
        if (is_session_configured)
        {
            std::unique_ptr<bm::Packet> packet_copy =
                bm_packet->clone_with_phv_reset_metadata_ptr();
            bm::PHV* phv_copy = packet_copy->get_phv();
            bm::FieldList* field_list = this->get_field_list(clone_field_list);
            field_list->copy_fields_between_phvs(phv_copy, phv);
            p.instanceType.In(phv_copy).set(PKT_INSTANCE_TYPE_EGRESS_CLONE);
            auto packet_size = bm_packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX);
            RegisterAccess::clear_all(packet_copy.get());
            packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, packet_size);
            if (config.mgid_valid)
            {
                NS_LOG_DEBUG("Cloning packet to MGID " << config.mgid);
                MulticastPacket(packet_copy.get(), config.mgid);
            }
            if (config.egress_port_valid)
            {
                NS_LOG_DEBUG("Cloning packet to egress port " << config.egress_port);
                Enqueue(config.egress_port, std::move(packet_copy));
            }
        }
    }

    uint32_t egress_spec = f_egress_spec.get_uint();
    if (egress_spec == m_dropPort)
    {
        NS_LOG_DEBUG("Dropping packet at the end of egress");
        // Nothing goes to the port; check for more packets.
        EgressDone(static_cast<uint32_t>(out_port));
        return;
    }

    deparser->deparse(bm_packet.get());

    // RECIRCULATE
    auto recirculate_flag = RegisterAccess::get_recirculate_flag(bm_packet.get());
    if (recirculate_flag)
    {
        NS_LOG_DEBUG("Recirculating packet");
        int field_list_id = recirculate_flag;
        RegisterAccess::set_recirculate_flag(bm_packet.get(), 0);
        bm::FieldList* field_list = this->get_field_list(field_list_id);
        std::unique_ptr<bm::Packet> packet_copy = bm_packet->clone_no_phv_ptr();
        bm::PHV* phv_copy = packet_copy->get_phv();
        phv_copy->reset_metadata();
        field_list->copy_fields_between_phvs(phv_copy, phv);
        p.instanceType.In(phv_copy).set(PKT_INSTANCE_TYPE_RECIRC);
        size_t packet_size = packet_copy->get_data_size();
        RegisterAccess::clear_all(packet_copy.get());
        packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, packet_size);
        p.packetLength.In(phv_copy).set(packet_size);
        packet_copy->set_ingress_length(packet_size);
        if (!AdmitToIngress(InputBuffer::PacketType::RECIRCULATE, std::move(packet_copy)))
        {
            NS_LOG_WARN("Input buffer full, recirculated packet dropped");
        }
        // Nothing goes to the port; try to serve the next queued packet.
        EgressDone(static_cast<uint32_t>(out_port));
        return;
    }

    // Convert the BMv2 packet to an ns-3 packet and extract routing metadata
    uint16_t protocol = RegisterAccess::get_ns_protocol(bm_packet.get());
    int addr_index = RegisterAccess::get_ns_address(bm_packet.get());
    Ptr<Packet> ns_packet = this->ConvertToNs3Packet(std::move(bm_packet));

    NS_LOG_DEBUG("Sending packet to NS-3 stack, Packet ID: " << ns_packet->GetUid()
                                                              << ", Size: " << ns_packet->GetSize()
                                                              << " bytes, Port: " << out_port);

    SendOrBuffer(static_cast<uint32_t>(out_port), TransferFrame{ns_packet, protocol, addr_index});
}

bool
P4CoreV1model::TransmitterFree(uint32_t port)
{
    if (m_portTxState[port].busy)
    {
        return false;
    }
    Ptr<SwitchedEthernetChannel> ch = m_switchNetDevice->GetPortChannel(port);
    return !(ch && ch->IsBusy(m_switchNetDevice->GetPortDeviceId(port)));
}

void
P4CoreV1model::SendOrBuffer(uint32_t port, TransferFrame&& frame)
{
    m_transferBuffers[port].push_back(std::move(frame));
    if (TransmitterFree(port))
    {
        TransmitNext(port);
    }
    // With a transfer buffer, the port can take its next packet while it sends
    ScheduleEgressIfNeeded(port);
}

void
P4CoreV1model::TransmitNext(uint32_t port)
{
    std::deque<TransferFrame>& buffer = m_transferBuffers[port];
    TransferFrame frame = std::move(buffer.front());
    buffer.pop_front();
    CheckPendingSwap(); // the last buffered frame may leave the switch now

    // Mark the port busy so that any re-entrant Enqueue() correctly sees it as
    // occupied, then transmit. The device calls PortTxComplete() once the
    // channel has serialised the frame.
    auto& pstate = m_portTxState[port];
    pstate.busy = true;
    if (!m_switchNetDevice->SendNs3Packet(frame.packet,
                                          static_cast<int>(port),
                                          frame.protocol,
                                          GetDestination(frame.addressIndex)))
    {
        // Dropped by the device: nothing is on the wire, free the port.
        pstate.txCompleteEvent = Simulator::ScheduleNow(&P4CoreV1model::PortTxComplete, this, port);
    }
}

void
P4CoreV1model::TransmitFromBuffer(uint32_t port)
{
    m_portTxState[port].bufferEvent = EventId();
    if (GetTransferBufferLength(port) > 0 && TransmitterFree(port))
    {
        TransmitNext(port);
    }
    // The transfer buffer has room again
    ScheduleEgressIfNeeded(port);
}

void
P4CoreV1model::EgressDone(uint32_t port)
{
    CheckPendingSwap(); // the egress dropped the packet, or it left for ingress
    NoteEgressDrop(port);
    if (m_queueScheduler->GetSize(port) > 0)
    {
        ScheduleEgressIfNeeded(port);
    }
}

// ---------------------------------------------------------------------------
// PortTxComplete — wire is free, service the next packet
// ---------------------------------------------------------------------------

void
P4CoreV1model::PortTxComplete(uint32_t port)
{
    NS_LOG_FUNCTION(this << port);
    if (m_tmFrameOnBridgePort.erase(port) > 0)
    {
        // The bridge port has sent the TM's frame (see TmTransmit()). Notify the
        // TM in an event of its own: the device calls this from its end of
        // transmission, and the TM sends the port's next frame at once.
        ScheduleTmNotifyTxDone(port, Time(0), TmTxOutcome::TRANSMITTED);
        return;
    }
    CheckPendingSwap(); // a frame left the port, or the device refused it

    auto& pstate = m_portTxState[port];
    pstate.busy = false;

    if (GetTransferBufferLength(port) > 0)
    {
        // The next frame waits in the transfer buffer: send it in this instant,
        // after the device has finished its end of transmission
        if (!P4simIsPending(pstate.bufferEvent))
        {
            pstate.bufferEvent =
                Simulator::ScheduleNow(&P4CoreV1model::TransmitFromBuffer, this, port);
        }
    }
    else if (m_queueScheduler->GetSize(port) > 0)
    {
        NS_LOG_DEBUG("Port " << port
                             << ": PortTxComplete – queued packets remain in the output queues,"
                                " scheduling next dequeue");
        ScheduleEgressIfNeeded(port);
    }
    else
    {
        NS_LOG_DEBUG("Port " << port << ": PortTxComplete – all queues empty, port idle");
    }
}

int
P4CoreV1model::ReceivePacket(Ptr<Packet> packetIn,
                             int inPort,
                             uint16_t protocol,
                             const Address& destination)
{
    NS_LOG_FUNCTION(this);

    std::unique_ptr<bm::Packet> bm_packet = ConvertToBmPacket(packetIn, inPort);

    bm::PHV* phv = bm_packet->get_phv();
    int len = bm_packet.get()->get_data_size();
    bm_packet.get()->set_ingress_port(inPort);
    phv->reset_metadata();

    // setting ns3 specific metadata in packet register
    RegisterAccess::clear_all(bm_packet.get());
    RegisterAccess::set_ns_protocol(bm_packet.get(), protocol);
    int addr_index = GetAddressIndex(destination);
    RegisterAccess::set_ns_address(bm_packet.get(), addr_index);

    // setting standard metadata
    const ProgramObjects& p = Program(phv);
    p.ingressPort.In(phv).set(inPort);

    // using packet register 0 to store length, this register will be updated for
    // each add_header / remove_header primitive call
    bm_packet->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, len);
    p.packetLength.In(phv).set(len);
    p.instanceType.In(phv).set(PKT_INSTANCE_TYPE_NORMAL);
    if (p.ingressTimestamp.Exists())
    {
        p.ingressTimestamp.In(phv).set(GetTimeStamp());
    }

    uint64_t packetId = bm_packet->get_packet_id();
    if (!AdmitToIngress(InputBuffer::PacketType::NORMAL, std::move(bm_packet)))
    {
        // The pipeline is slower than the arriving traffic (see SwitchRate)
        ForgetArrival(packetId);
        NS_LOG_WARN("Switch ID " << m_p4SwitchId << ": input buffer full, packet from port "
                                 << inPort << " dropped");
        m_switchNetDevice->NotifyMacRxDrop(packetIn);
        return -1;
    }
    NS_LOG_DEBUG("Packet received by P4CoreV1model, Port: "
                 << inPort << ", Packet ID: " << m_packetId << ", Size: " << len << " bytes");
    return 0;
}

bool
P4CoreV1model::AdmitToIngress(InputBuffer::PacketType type, std::unique_ptr<bm::Packet>&& packet)
{
    if (!input_buffer->push_front(type, std::move(packet)))
    {
        return false;
    }
    StartIngress();
    return true;
}

size_t
P4CoreV1model::GetNInputPackets() const
{
    return input_buffer->size();
}

void
P4CoreV1model::HandleIngressPipeline()
{
    NS_LOG_FUNCTION(this);

    std::unique_ptr<bm::Packet> bm_packet;
    input_buffer->pop_back(&bm_packet);
    if (bm_packet == nullptr)
        return;

    bm::PHV* phv = bm_packet->get_phv();
    const ProgramObjects& p = Program(phv);
    bm::Parser* parser = p.parser;
    bm::Pipeline* ingress_mau = p.ingress;

    uint32_t ingress_port = bm_packet->get_ingress_port();

    NS_LOG_INFO("Processing packet from port "
                << ingress_port << ", Packet ID: " << bm_packet->get_packet_id()
                << ", Size: " << bm_packet->get_data_size() << " bytes");

    auto ingress_packet_size = bm_packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX);

    /* This looks like it comes out of the blue. However this is needed for
         ingress cloning. The parser updates the buffer state (pops the parsed
         headers) to make the deparser's job easier (the same buffer is
         re-used). But for ingress cloning, the original packet is needed. This
         kind of looks hacky though. Maybe a better solution would be to have the
         parser leave the buffer unchanged, and move the pop logic to the
         deparser. TODO? */
    const bm::Packet::buffer_state_t packet_in_state = bm_packet->save_buffer_state();

    // With a target profile: what the packet does here sets when it reaches the queues
    IngressPass pass(*this, *bm_packet, "parser", "ingress");
    parser->parse(bm_packet.get());

    if (p.parserError.Exists())
    {
        p.parserError.In(phv).set(bm_packet->get_error_code().get());
    }
    if (p.checksumError.Exists())
    {
        p.checksumError.In(phv).set(bm_packet->get_checksum_error() ? 1 : 0);
    }

    ingress_mau->apply(bm_packet.get());
    pass.IngressDone();

    bm_packet->reset_exit();

    bm::Field& f_egress_spec = p.egressSpec.In(phv);
    uint32_t egress_spec = f_egress_spec.get_uint();

    auto clone_mirror_session_id = RegisterAccess::get_clone_mirror_session_id(bm_packet.get());
    auto clone_field_list = RegisterAccess::get_clone_field_list(bm_packet.get());

    int learn_id = RegisterAccess::get_lf_field_list(bm_packet.get());
    unsigned int mgid = 0u;

    // detect mcast support, if this is true we assume that other fields needed
    // for mcast are also defined
    if (p.mcastGrp.Exists())
    {
        mgid = p.mcastGrp.In(phv).get_uint();
    }

    // INGRESS CLONING
    if (clone_mirror_session_id)
    {
        NS_LOG_INFO("Cloning packet at ingress, Packet ID: "
                    << bm_packet->get_packet_id() << ", Size: " << bm_packet->get_data_size()
                    << " bytes");

        RegisterAccess::set_clone_mirror_session_id(bm_packet.get(), 0);
        RegisterAccess::set_clone_field_list(bm_packet.get(), 0);
        MirroringSessionConfig config;
        // Extract the part of clone_mirror_session_id that contains the
        // actual session id.
        clone_mirror_session_id &= RegisterAccess::MIRROR_SESSION_ID_MASK;
        bool is_session_configured =
            GetMirroringSession(static_cast<int>(clone_mirror_session_id), &config);
        if (is_session_configured)
        {
            const bm::Packet::buffer_state_t packet_out_state = bm_packet->save_buffer_state();
            bm_packet->restore_buffer_state(packet_in_state);
            int field_list_id = clone_field_list;
            std::unique_ptr<bm::Packet> bm_packet_copy = bm_packet->clone_no_phv_ptr();
            RegisterAccess::clear_all(bm_packet_copy.get());
            bm_packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX,
                                         ingress_packet_size);

            // We need to parse again.
            // The alternative would be to pay the (huge) price of PHV copy for
            // every ingress packet.
            // Since parsers can branch on the ingress port, we need to preserve it
            // to ensure re-parsing gives the same result as the original parse.
            // TODO(https://github.com/p4lang/behavioral-model/issues/795): other
            // standard metadata should be preserved as well.
            p.ingressPort.In(bm_packet_copy->get_phv()).set(ingress_port);
            parser->parse(bm_packet_copy.get());
            CopyFieldList(bm_packet,
                          bm_packet_copy,
                          PKT_INSTANCE_TYPE_INGRESS_CLONE,
                          field_list_id);
            if (config.mgid_valid)
            {
                NS_LOG_DEBUG("Cloning packet to MGID " << config.mgid);
                MulticastPacket(bm_packet_copy.get(), config.mgid);
            }
            if (config.egress_port_valid)
            {
                NS_LOG_DEBUG("Cloning packet to egress port "
                             << config.egress_port << ", Packet ID: " << bm_packet->get_packet_id()
                             << ", Size: " << bm_packet->get_data_size() << " bytes");
                Enqueue(config.egress_port, std::move(bm_packet_copy));
            }
            bm_packet->restore_buffer_state(packet_out_state);
        }
    }

    // LEARNING
    if (learn_id > 0)
    {
        Learn(learn_id, *bm_packet);
    }

    // RESUBMIT
    auto resubmit_flag = RegisterAccess::get_resubmit_flag(bm_packet.get());
    if (resubmit_flag)
    {
        NS_LOG_DEBUG("Resubmitting packet");

        // get the packet ready for being parsed again at the beginning of
        // ingress
        bm_packet->restore_buffer_state(packet_in_state);
        int field_list_id = resubmit_flag;
        RegisterAccess::set_resubmit_flag(bm_packet.get(), 0);
        // TODO(antonin): a copy is not needed here, but I don't yet have an
        // optimized way of doing this
        std::unique_ptr<bm::Packet> bm_packet_copy = bm_packet->clone_no_phv_ptr();
        bm::PHV* phv_copy = bm_packet_copy->get_phv();
        CopyFieldList(bm_packet, bm_packet_copy, PKT_INSTANCE_TYPE_RESUBMIT, field_list_id);
        RegisterAccess::clear_all(bm_packet_copy.get());
        bm_packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, ingress_packet_size);
        p.packetLength.In(phv_copy).set(ingress_packet_size);

        if (!AdmitToIngress(InputBuffer::PacketType::RESUBMIT, std::move(bm_packet_copy)))
        {
            NS_LOG_WARN("Input buffer full, resubmitted packet dropped");
        }
        return;
    }

    // MULTICAST
    if (mgid != 0)
    {
        NS_LOG_DEBUG("Multicast requested for packet");
        p.instanceType.In(phv).set(PKT_INSTANCE_TYPE_REPLICATION);
        MulticastPacket(bm_packet.get(), mgid);
        // when doing MulticastPacket, we discard the original packet
        return;
    }

    uint32_t egress_port = egress_spec;
    NS_LOG_DEBUG("Egress port is " << egress_port);

    if (egress_port == m_dropPort)
    {
        // drop packet
        NS_LOG_DEBUG("Dropping packet at the end of ingress");
        return;
    }
    p.instanceType.In(phv).set(PKT_INSTANCE_TYPE_NORMAL);

    NS_LOG_DEBUG("Packet ID: " << bm_packet->get_packet_id()
                               << ", Size: " << bm_packet->get_data_size()
                               << " bytes, Egress Port: " << egress_port);
    Enqueue(egress_port, std::move(bm_packet));
}

void
P4CoreV1model::EnqueueNow(uint32_t egress_port, std::unique_ptr<bm::Packet>&& packet)
{
    // Opt-in VOQ + fabric path.  Steer normal port traffic into the Traffic
    // Manager; anything with an out-of-range port (e.g. CPU / drop ports beyond
    // the VOQ's N*N matrix) falls through to the legacy output-queued path
    // below.  When m_enableVoqFabric is false this branch is never taken and the
    // switch behaves exactly as before.
    if (m_enableVoqFabric && m_trafficManager)
    {
        const uint32_t n = m_trafficManager->GetNumPorts();
        const uint32_t in_port = static_cast<uint32_t>(packet->get_ingress_port());
        if (egress_port < n && in_port < n)
        {
            EnqueueToTrafficManager(egress_port, std::move(packet));
            return;
        }
        NS_LOG_DEBUG("VOQ path: port out of range (in=" << in_port << ", out=" << egress_port
                                                        << ", N=" << n
                                                        << "); using the output queues");
    }

    packet->set_egress_port(egress_port);

    bm::PHV* phv = packet->get_phv();
    const ProgramObjects& p = Program(phv);

    // What the queue scheduler needs to know about the packet
    P4QueueMetadata meta;
    meta.priority = p.priority.Exists() ? p.priority.In(phv).get<uint32_t>() : 0u;
    meta.timestamp = GetTimeStamp();
    meta.bytes = static_cast<uint32_t>(packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX));
    for (size_t i = 0; i < p.inputFields.size(); i++)
    {
        if (p.inputFields[i].Exists())
        {
            meta.fields[i] = p.inputFields[i].In(phv).get<uint64_t>();
        }
    }

    if (m_enableQueueingMetadata)
    {
        p.enqTimestamp.In(phv).set(GetTimeStamp());
        p.enqQdepth.In(phv).set(m_queueScheduler->GetEnqueueDepth(egress_port, meta));
    }

    std::unique_ptr<bm::Packet> pushedOut;
    if (!m_queueScheduler->Enqueue(egress_port, meta, packet, &pushedOut) || pushedOut)
    {
        // A full queue dropped the packet, or a queued one: the switch may hold
        // no packet now
        NS_LOG_DEBUG("Port " << egress_port << ": the output queues dropped a packet");
        pushedOut.reset();
        packet.reset();
        CheckPendingSwap();
    }
    else
    {
        NS_LOG_DEBUG("Packet enqueued in queue buffer with Port: " << egress_port << ", Priority: "
                                                                   << meta.priority);
    }

    // Event-driven scheduler: trigger a dequeue attempt for this port if it is
    // currently idle and no event is already pending.
    ScheduleEgressIfNeeded(egress_port);
}

bool
P4CoreV1model::HandleEgressPipeline(size_t workerId)
{
    NS_LOG_FUNCTION("HandleEgressPipeline (event-driven, per-port)");

    bool any_queued = false;
    for (int i = 0; i < SSWITCH_VIRTUAL_QUEUE_NUM_V1MODEL; i++)
    {
        if (m_queueScheduler->GetSize(i) > 0)
        {
            any_queued = true;
            ScheduleEgressIfNeeded(static_cast<uint32_t>(i));
        }
    }
    return any_queued;
}

void
P4CoreV1model::CalculateScheduleTime()
{
    // SwitchRate limits the whole pipeline (see StartIngress()); 0 = no limit.
    // The egress queues have no rate limit unless SetEgressQueueRate() and the
    // like set one, as in BMv2.
    SetPipelineRate(m_switchRate);

    // Try to obtain the physical link rate from port 0 so that
    // the event-driven scheduler can model per-packet transmission delay
    // accurately.  Fall back to 1 Gbps if no port is attached yet.
    if (m_switchNetDevice && m_switchNetDevice->GetNPorts() > 0)
    {
        uint64_t rate = m_switchNetDevice->GetPortDataRate(0).GetBitRate();
        if (rate > 0)
        {
            m_linkRateBps = rate;
            NS_LOG_INFO("Switch ID " << m_p4SwitchId
                                     << ": link rate from port 0 = " << m_linkRateBps << " bps");
        }
        else
        {
            NS_LOG_DEBUG("Switch ID " << m_p4SwitchId
                                      << ": no data rate on port 0; using default 1 Gbps");
        }
    }

    NS_LOG_DEBUG("Switch ID: " << m_p4SwitchId << " SwitchRate = " << m_switchRate
                               << " pps (0 = no limit), link rate = " << m_linkRateBps << " bps");
}

void
P4CoreV1model::MulticastPacket(bm::Packet* packet, unsigned int mgid)
{
    NS_LOG_FUNCTION(this);
    auto* phv = packet->get_phv();
    const ProgramObjects& p = Program(phv);
    auto& f_rid = Required(p.egressRid, "intrinsic_metadata.egress_rid").In(phv);
    // As in simple_switch, the LAG hash of the P4 program (lag_hash in
    // standard_metadata) selects the member port of each LAG in the group
    uint64_t lag_hash = 0;
    if (p.lagHash.Exists())
    {
        lag_hash = p.lagHash.In(phv).get<uint64_t>();
    }
    const auto pre_out = m_pre->replicate({mgid, lag_hash});
    auto packet_size = packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX);
    for (const auto& out : pre_out)
    {
        auto egress_port = out.egress_port;
        NS_LOG_DEBUG("Replicating packet on port " << egress_port);
        f_rid.set(out.rid);
        std::unique_ptr<bm::Packet> packet_copy = packet->clone_with_phv_ptr();
        RegisterAccess::clear_all(packet_copy.get());
        packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, packet_size);
        Enqueue(egress_port, std::move(packet_copy));
    }
}

void
P4CoreV1model::CopyFieldList(const std::unique_ptr<bm::Packet>& packet,
                             const std::unique_ptr<bm::Packet>& packetCopy,
                             PktInstanceTypeV1model copyType,
                             int fieldListId)
{
    bm::PHV* phv_copy = packetCopy->get_phv();
    phv_copy->reset_metadata();
    bm::FieldList* field_list = this->get_field_list(fieldListId);
    field_list->copy_fields_between_phvs(phv_copy, packet->get_phv());
    Program(phv_copy).instanceType.In(phv_copy).set(copyType);
}

int
P4CoreV1model::SetEgressPriorityQueueDepth(size_t port, size_t priority, const size_t depth_pkts)
{
    return m_queueScheduler->SetCapacity(port, priority, depth_pkts);
}

int
P4CoreV1model::SetEgressQueueDepth(size_t port, const size_t depth_pkts)
{
    return m_queueScheduler->SetPortCapacity(port, depth_pkts);
}

int
P4CoreV1model::SetAllEgressQueueDepths(const size_t depth_pkts)
{
    return m_queueScheduler->SetAllCapacities(depth_pkts);
}

int
P4CoreV1model::SetEgressPriorityQueueRate(size_t port, size_t priority, const uint64_t rate_pps)
{
    return m_queueScheduler->SetRate(port, priority, rate_pps);
}

int
P4CoreV1model::SetEgressQueueRate(size_t port, const uint64_t rate_pps)
{
    return m_queueScheduler->SetPortRate(port, rate_pps);
}

int
P4CoreV1model::SetAllEgressQueueRates(const uint64_t rate_pps)
{
    return m_queueScheduler->SetAllRates(rate_pps);
}

size_t
P4CoreV1model::GetNQueuesPerPort() const
{
    return m_nbQueuesPerPort;
}

size_t
P4CoreV1model::GetEgressPriorityQueueDepth(size_t port, size_t priority) const
{
    return m_queueScheduler->GetCapacity(port, priority);
}

uint64_t
P4CoreV1model::GetEgressPriorityQueueRate(size_t port, size_t priority) const
{
    return m_queueScheduler->GetRate(port, priority);
}

void
P4CoreV1model::SetQueueScheduler(Ptr<P4QueueScheduler> scheduler)
{
    NS_LOG_FUNCTION(this << scheduler);
    NS_ABORT_MSG_IF(!scheduler, "Switch ID " << m_p4SwitchId << ": no queue scheduler");
    NS_ABORT_MSG_IF(m_started,
                    "Switch ID " << m_p4SwitchId
                                 << ": SetQueueScheduler() after the switch has started");
    scheduler->Configure(m_p4SwitchId, m_queueBufferSize, m_nbQueuesPerPort);
    m_queueScheduler = scheduler;
}

Ptr<P4QueueScheduler>
P4CoreV1model::GetQueueScheduler() const
{
    return m_queueScheduler;
}

const std::vector<std::string>&
P4CoreV1model::GetSchedulerInputFields() const
{
    return m_inputFields;
}

const std::vector<std::string>&
P4CoreV1model::GetSchedulerOutputFields() const
{
    return m_outputFields;
}

void
P4CoreV1model::ResolveSchedulerFields()
{
    const std::string scheduler = m_queueScheduler->GetInstanceTypeId().GetName();
    std::string config; // the program's JSON, read once a field needs it
    auto resolve = [&](const std::vector<P4SchedulerField>& fields,
                       const std::string& kind,
                       std::vector<std::string>* resolved) {
        NS_ABORT_MSG_IF(fields.size() > P4QueueMetadata::MAX_FIELDS,
                        "Switch ID " << m_p4SwitchId << ": " << scheduler << " names "
                                     << fields.size() << " " << kind << " fields, at most "
                                     << P4QueueMetadata::MAX_FIELDS);
        resolved->assign(fields.size(), "");
        for (size_t i = 0; i < fields.size(); i++)
        {
            if (fields[i].name.empty())
            {
                continue;
            }
            if (config.empty())
            {
                config = get_config();
            }
            std::string error =
                FindMetadataField(config, fields[i].name, fields[i].attribute, &(*resolved)[i]);
            NS_ABORT_MSG_IF(!error.empty(),
                            "Switch ID " << m_p4SwitchId << ": " << scheduler << ": " << error);
            NS_LOG_INFO("Switch ID " << m_p4SwitchId << ": " << kind << " field "
                                     << fields[i].attribute << " is " << (*resolved)[i]);
        }
    };
    resolve(m_queueScheduler->GetInputFields(), "input", &m_inputFields);
    resolve(m_queueScheduler->GetOutputFields(), "output", &m_outputFields);
}

std::string
P4CoreV1model::FindMetadataField(const std::string& config,
                                 const std::string& name,
                                 const std::string& attribute,
                                 std::string* field)
{
    // P4c puts the fields of the user metadata into the header "scalars", named
    // "<struct type>.<field>" (meta.rank of a struct metadata_t: metadata_t.rank),
    // next to its temporaries (tmp_0, ...), which have no dot
    Json::Value root;
    Json::CharReaderBuilder reader;
    std::string errors;
    std::istringstream stream(config);
    if (!Json::parseFromStream(reader, stream, &root, &errors))
    {
        return "cannot read the P4 program: " + errors;
    }
    std::string scalarsType;
    for (const Json::Value& header : root["headers"])
    {
        if (header["name"].asString() == "scalars")
        {
            scalarsType = header["header_type"].asString();
        }
    }
    std::vector<std::pair<std::string, int>> matches; // name, bits
    std::string fields;                               // the metadata fields, for the message
    const std::string suffix = "." + name;
    for (const Json::Value& type : root["header_types"])
    {
        if (type["name"].asString() != scalarsType)
        {
            continue;
        }
        for (const Json::Value& f : type["fields"])
        {
            std::string candidate = f[0].asString();
            if (candidate.find('.') == std::string::npos)
            {
                continue; // a temporary or padding
            }
            fields += (fields.empty() ? "" : ", ") + candidate;
            bool endsWith =
                candidate.size() > suffix.size() &&
                candidate.compare(candidate.size() - suffix.size(), suffix.size(), suffix) == 0;
            if (candidate == name || endsWith)
            {
                matches.emplace_back(candidate, f[1].asInt());
            }
        }
    }
    if (matches.empty())
    {
        return "the P4 program has no metadata field \"" + name + "\" for " + attribute +
               "; its metadata fields: " + (fields.empty() ? std::string("none") : fields);
    }
    if (matches.size() > 1)
    {
        std::string names;
        for (const auto& m : matches)
        {
            names += (names.empty() ? "" : ", ") + m.first;
        }
        return "several metadata fields match " + attribute + " \"" + name + "\": " + names +
               "; give the full name";
    }
    if (matches[0].second > 64)
    {
        return "the field " + matches[0].first + " (" + attribute + ") has " +
               std::to_string(matches[0].second) + " bits, at most 64";
    }
    *field = "scalars." + matches[0].first;
    return "";
}

const P4CoreV1model::ProgramObjects&
P4CoreV1model::Program(bm::PHV* phv)
{
    if (m_program.found)
    {
        // Every PHV until the next swap is the program's (ProgramSwapped())
        NS_ASSERT_MSG(phv->num_headers() == m_program.headers,
                      "a PHV of another program: the program changed without ProgramSwapped()");
        return m_program;
    }
    // Once per program: at the first packet after the start and after a swap
    // (ProgramSwapped(), which swaps only when the switch holds no packet, so
    // every PHV from then on is the new program's)
    ProgramObjects p;
    p.parser = get_parser("parser");
    p.ingress = get_pipeline("ingress");
    p.egress = get_pipeline("egress");
    p.deparser = get_deparser("deparser");
    // simple_switch requires these of every v1model program
    const char* const required[] = {"standard_metadata.ingress_port",
                                    "standard_metadata.packet_length",
                                    "standard_metadata.instance_type",
                                    "standard_metadata.egress_spec",
                                    "standard_metadata.egress_port"};
    PhvField* const requiredFields[] = {&p.ingressPort,
                                        &p.packetLength,
                                        &p.instanceType,
                                        &p.egressSpec,
                                        &p.egressPort};
    for (size_t i = 0; i < std::size(required); i++)
    {
        *requiredFields[i] = Required(FindField(phv, required[i]), required[i]);
    }
    p.parserError = FindField(phv, "standard_metadata.parser_error");
    p.checksumError = FindField(phv, "standard_metadata.checksum_error");
    p.ingressTimestamp = FindField(phv, "intrinsic_metadata.ingress_global_timestamp");
    p.egressTimestamp = FindField(phv, "intrinsic_metadata.egress_global_timestamp");
    p.mcastGrp = FindField(phv, "intrinsic_metadata.mcast_grp");
    p.priority = FindField(phv, "intrinsic_metadata.priority");
    p.egressRid = FindField(phv, "intrinsic_metadata.egress_rid");
    p.lagHash = FindField(phv, "intrinsic_metadata.lag_hash");
    p.enqTimestamp = FindField(phv, "queueing_metadata.enq_timestamp");
    p.enqQdepth = FindField(phv, "queueing_metadata.enq_qdepth");
    p.deqTimedelta = FindField(phv, "queueing_metadata.deq_timedelta");
    p.deqQdepth = FindField(phv, "queueing_metadata.deq_qdepth");
    p.qid = FindField(phv, "queueing_metadata.qid");
    if (m_enableQueueingMetadata)
    {
        Required(p.enqTimestamp, "queueing_metadata.enq_timestamp");
        Required(p.enqQdepth, "queueing_metadata.enq_qdepth");
        Required(p.deqTimedelta, "queueing_metadata.deq_timedelta");
        Required(p.deqQdepth, "queueing_metadata.deq_qdepth");
    }
    // The scheduler's fields; ResolveSchedulerFields() found the names
    for (const std::string& name : m_inputFields)
    {
        p.inputFields.push_back(name.empty() ? PhvField{} : Required(FindField(phv, name), name));
    }
    for (const std::string& name : m_outputFields)
    {
        p.outputFields.push_back(name.empty() ? PhvField{} : Required(FindField(phv, name), name));
    }
    p.found = true;
    p.headers = phv->num_headers();
    m_program = std::move(p);
    NS_LOG_INFO("Switch ID " << m_p4SwitchId << ": found the fields and objects of the program");
    return m_program;
}

P4CoreV1model::PhvField
P4CoreV1model::FindField(bm::PHV* phv, const std::string& name)
{
    PhvField found;
    if (name.empty() || !phv->has_field(name))
    {
        return found;
    }
    // The name may be an alias (intrinsic_metadata.ingress_global_timestamp is
    // standard_metadata.ingress_global_timestamp): find the field's header
    const bm::Field& field = phv->get_field(name);
    int index = 0;
    for (auto it = phv->header_begin(); it != phv->header_end(); ++it, ++index)
    {
        int offset = it->get_field_offset(field);
        if (offset >= 0)
        {
            found.header = index;
            found.offset = offset;
            return found;
        }
    }
    return found;
}

P4CoreV1model::PhvField
P4CoreV1model::Required(PhvField field, std::string_view name) const
{
    NS_ABORT_MSG_IF(!field.Exists(),
                    "Switch ID " << m_p4SwitchId << ": the P4 program has no field " << name);
    return field;
}

// ---------------------------------------------------------------------------
// VOQ + fabric Traffic Manager (opt-in) integration
// ---------------------------------------------------------------------------

void
P4CoreV1model::SetEnableVoqFabric(bool enable)
{
    NS_LOG_FUNCTION(this << enable);
    m_enableVoqFabric = enable;
}

bool
P4CoreV1model::GetEnableVoqFabric() const
{
    return m_enableVoqFabric;
}

Ptr<P4TrafficManager>
P4CoreV1model::GetTrafficManager() const
{
    return m_trafficManager;
}

void
P4CoreV1model::EnqueueToTrafficManager(uint32_t egress_port, std::unique_ptr<bm::Packet>&& packet)
{
    NS_LOG_FUNCTION(this << egress_port);

    packet->set_egress_port(egress_port);
    bm::PHV* phv = packet->get_phv();
    const ProgramObjects& p = Program(phv);

    // Priority 0..7 from the P4 program (7 = highest), matching the Traffic
    // Manager's priority convention.  Clamp defensively.
    size_t priority = p.priority.Exists() ? p.priority.In(phv).get<size_t>() : 0u;
    if (priority >= P4_TM_NUM_PRIORITIES)
    {
        priority = P4_TM_NUM_PRIORITIES - 1;
    }

    const uint32_t in_port = static_cast<uint32_t>(packet->get_ingress_port());
    const uint32_t size_bytes = static_cast<uint32_t>(packet->get_data_size());

    if (m_enableQueueingMetadata)
    {
        p.enqTimestamp.In(phv).set(GetTimeStamp());
        p.enqQdepth.In(phv).set(
            m_trafficManager->VoqLength(in_port, egress_port, static_cast<uint8_t>(priority)));
    }

    auto payload = std::make_unique<BmPacketPayload>(std::move(packet));
    bool accepted = m_trafficManager->EnqueueToVoq(std::move(payload),
                                                   size_bytes,
                                                   in_port,
                                                   egress_port,
                                                   static_cast<uint8_t>(priority));
    if (!accepted)
    {
        NS_LOG_DEBUG("Traffic Manager dropped packet (in=" << in_port << ", out=" << egress_port
                                                           << ", prio=" << priority << ")");
    }
}

void
P4CoreV1model::TmTransmit(uint32_t outPort, uint8_t priority, std::unique_ptr<TmPayload> payload)
{
    NS_LOG_FUNCTION(this << outPort << static_cast<uint32_t>(priority));

    // Recover the bm::Packet handed to the Traffic Manager at enqueue time.
    auto* wrapper = dynamic_cast<BmPacketPayload*>(payload.get());
    if (!wrapper || !wrapper->m_packet)
    {
        NS_LOG_ERROR("TmTransmit: unexpected/empty payload, dropping");
        // Nothing to serialise: free the port immediately so egress advances,
        // and account for the frame as dropped (it never reached the wire).
        ScheduleTmNotifyTxDone(outPort, Time(0), TmTxOutcome::DROPPED);
        return;
    }
    std::unique_ptr<bm::Packet> bm_packet = std::move(wrapper->m_packet);

    // ---- Run the egress pipeline on the serialised packet ----
    bm::PHV* phv = bm_packet->get_phv();
    const ProgramObjects& p = Program(phv);
    bm::Pipeline* egress_mau = p.egress;
    bm::Deparser* deparser = p.deparser;

    if (p.egressTimestamp.Exists())
    {
        p.egressTimestamp.In(phv).set(GetTimeStamp());
    }

    if (m_enableQueueingMetadata)
    {
        uint64_t enq_timestamp = p.enqTimestamp.In(phv).get<uint64_t>();
        p.deqTimedelta.In(phv).set(GetTimeStamp() - enq_timestamp);
        p.deqQdepth.In(phv).set(m_trafficManager->EgressLength(outPort, priority));
        if (p.qid.Exists() && priority < m_nbQueuesPerPort)
        {
            p.qid.In(phv).set(priority);
        }
    }

    p.egressPort.In(phv).set(outPort);

    bm::Field& f_egress_spec = p.egressSpec.In(phv);
    f_egress_spec.set(0);

    p.packetLength.In(phv).set(bm_packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX));

    egress_mau->apply(bm_packet.get());

    // EGRESS CLONING
    auto clone_mirror_session_id = RegisterAccess::get_clone_mirror_session_id(bm_packet.get());
    auto clone_field_list = RegisterAccess::get_clone_field_list(bm_packet.get());
    if (clone_mirror_session_id)
    {
        NS_LOG_DEBUG("Cloning packet at egress, Packet ID: " << bm_packet->get_packet_id());
        RegisterAccess::set_clone_mirror_session_id(bm_packet.get(), 0);
        RegisterAccess::set_clone_field_list(bm_packet.get(), 0);
        MirroringSessionConfig config;
        clone_mirror_session_id &= RegisterAccess::MIRROR_SESSION_ID_MASK;
        bool is_session_configured =
            GetMirroringSession(static_cast<int>(clone_mirror_session_id), &config);
        if (is_session_configured)
        {
            std::unique_ptr<bm::Packet> packet_copy =
                bm_packet->clone_with_phv_reset_metadata_ptr();
            bm::PHV* phv_copy = packet_copy->get_phv();
            bm::FieldList* field_list = this->get_field_list(clone_field_list);
            field_list->copy_fields_between_phvs(phv_copy, phv);
            p.instanceType.In(phv_copy).set(PKT_INSTANCE_TYPE_EGRESS_CLONE);
            auto packet_size = bm_packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX);
            RegisterAccess::clear_all(packet_copy.get());
            packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, packet_size);
            if (config.mgid_valid)
            {
                NS_LOG_DEBUG("Cloning packet to MGID " << config.mgid);
                MulticastPacket(packet_copy.get(), config.mgid);
            }
            if (config.egress_port_valid)
            {
                NS_LOG_DEBUG("Cloning packet to egress port " << config.egress_port);
                Enqueue(config.egress_port, std::move(packet_copy));
            }
        }
    }

    uint32_t egress_spec = f_egress_spec.get_uint();
    if (egress_spec == m_dropPort)
    {
        NS_LOG_DEBUG("Dropping packet at the end of egress (VOQ path)");
        // Dropped by the egress pipeline: no wire time, free the port immediately
        // and account for the frame as dropped rather than transmitted.
        NoteEgressDrop(outPort);
        ScheduleTmNotifyTxDone(outPort, Time(0), TmTxOutcome::DROPPED);
        return;
    }

    deparser->deparse(bm_packet.get());

    // RECIRCULATE
    auto recirculate_flag = RegisterAccess::get_recirculate_flag(bm_packet.get());
    if (recirculate_flag)
    {
        NS_LOG_DEBUG("Recirculating packet (VOQ path)");
        int field_list_id = recirculate_flag;
        RegisterAccess::set_recirculate_flag(bm_packet.get(), 0);
        bm::FieldList* field_list = this->get_field_list(field_list_id);
        std::unique_ptr<bm::Packet> packet_copy = bm_packet->clone_no_phv_ptr();
        bm::PHV* phv_copy = packet_copy->get_phv();
        phv_copy->reset_metadata();
        field_list->copy_fields_between_phvs(phv_copy, phv);
        p.instanceType.In(phv_copy).set(PKT_INSTANCE_TYPE_RECIRC);
        size_t packet_size = packet_copy->get_data_size();
        RegisterAccess::clear_all(packet_copy.get());
        packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, packet_size);
        p.packetLength.In(phv_copy).set(packet_size);
        packet_copy->set_ingress_length(packet_size);
        if (!AdmitToIngress(InputBuffer::PacketType::RECIRCULATE, std::move(packet_copy)))
        {
            NS_LOG_WARN("Input buffer full, recirculated packet dropped");
        }
        // Recirculated, not transmitted: free the port immediately and account
        // for the frame as recirculated (it is sent for real on a later pass).
        NoteEgressDrop(outPort);
        ScheduleTmNotifyTxDone(outPort, Time(0), TmTxOutcome::RECIRCULATED);
        return;
    }

    // Convert to an ns-3 packet and hand it to the NetDevice.  The Traffic
    // Manager chose this frame; the channel/PHY now decides its serialisation
    // time and we report completion back so the TM can serve the next frame.
    uint16_t protocol = RegisterAccess::get_ns_protocol(bm_packet.get());
    int addr_index = RegisterAccess::get_ns_address(bm_packet.get());
    Ptr<Packet> ns_packet = this->ConvertToNs3Packet(std::move(bm_packet));
    uint32_t frameBytes = ns_packet->GetSize();

    NS_LOG_DEBUG("VOQ path TX to NS-3 stack, Packet ID: " << ns_packet->GetUid()
                                                          << ", Size: " << frameBytes
                                                          << " bytes, Port: " << outPort);

    // Serialisation time is set by the port's channel (the PHY), not by the TM.
    // SendNs3Packet() reports whether the frame was actually handed to the wire
    // and, on a switched-Ethernet port, its serialisation time -- so we neither
    // recompute that time independently (which could drift) nor count a
    // dropped frame as sent.
    //
    // A bridge port's device reports the end of the transmission itself
    // (PhyTxEnd or PhyTxDrop; one transmission time later if it has no
    // PhyTxEnd), and PortTxComplete() then notifies the TM. Mark the port
    // before the send: the device may report the end before SendNs3Packet()
    // returns, e.g. a CSMA device on a detached link drops the frame at once.
    const bool bridgePort = static_cast<bool>(m_switchNetDevice->GetBridgePort(outPort));
    if (bridgePort)
    {
        m_tmFrameOnBridgePort.insert(outPort);
    }
    Time txTime;
    bool sent = m_switchNetDevice->SendNs3Packet(ns_packet,
                                                 static_cast<int>(outPort),
                                                 protocol,
                                                 GetDestination(addr_index),
                                                 &txTime);

    // On success, report completion when the last bit has been serialised; the
    // sender is then free to send the next frame (the channel allows this while
    // the frame is still propagating).  On failure (channel busy / bad port),
    // free the port now and account for the frame as dropped.
    if (!sent)
    {
        m_tmFrameOnBridgePort.erase(outPort);
        ScheduleTmNotifyTxDone(outPort, Time(0), TmTxOutcome::DROPPED);
    }
    else if (!bridgePort)
    {
        ScheduleTmNotifyTxDone(outPort, txTime, TmTxOutcome::TRANSMITTED);
    }
}

void
P4CoreV1model::ScheduleTmNotifyTxDone(uint32_t outPort, Time delay, TmTxOutcome outcome)
{
    // Only one frame is in flight per port in completion-driven egress, but
    // cancel any stale pending completion defensively before replacing it.
    auto it = m_pendingTxDone.find(outPort);
    if (it != m_pendingTxDone.end())
    {
        Simulator::Cancel(it->second);
    }
    m_pendingTxDone[outPort] =
        Simulator::Schedule(delay, &P4CoreV1model::TmNotifyTxDone, this, outPort, outcome);
}

void
P4CoreV1model::TmNotifyTxDone(uint32_t outPort, TmTxOutcome outcome)
{
    CheckPendingSwap(); // also called for a packet that the egress dropped
    m_pendingTxDone.erase(outPort);
    if (m_trafficManager)
    {
        m_trafficManager->NotifyEgressTxComplete(outPort, outcome);
    }
}

} // namespace ns3