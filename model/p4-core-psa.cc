/* Copyright 2013-present Barefoot Networks, Inc.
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
 * Author: Antonin Bas<antonin@barefootnetworks.com>
 * Modified: Mingyu Ma<mingyu.ma@tu-dresden.de>
 */

#include "ns3/p4-core-psa.h"

#include "ns3/data-rate.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/psa-externs.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/register-access-v1model.h"
#include "ns3/simulator.h"

NS_LOG_COMPONENT_DEFINE("P4CorePsa");

#undef LOG_INFO
#undef LOG_ERROR
#undef LOG_DEBUG
#undef LOG_WARN
#undef LOG_LOGIC

namespace ns3
{

namespace
{

struct hash_ex_psa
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

struct bmv2_hash_psa
{
    uint64_t operator()(const char* buf, size_t s) const
    {
        return bm::hash::xxh64(buf, s);
    }
};

} // namespace

// if REGISTER_HASH calls placed in the anonymous namespace, some compiler can
// give an unused variable warning
REGISTER_HASH(hash_ex_psa);
REGISTER_HASH(bmv2_hash_psa);

P4CorePsa::P4CorePsa(P4SwitchNetDevice* net_device,
                     bool enable_swap,
                     uint64_t packet_rate,
                     size_t input_buffer_size,
                     size_t queue_buffer_size,
                     size_t nb_queues_per_port)
    : P4SwitchCore(net_device, enable_swap),
      m_packetId(0),
      m_switchRate(packet_rate),
      m_nbQueuesPerPort(nb_queues_per_port),
      m_inputBufferSize(input_buffer_size),
      input_buffer(input_buffer_size),
      output_buffer(SSWITCH_VIRTUAL_QUEUE_NUM_PSA)
{
    // The output queues of psa_switch until SetQueueScheduler() replaces them
    InitQueueScheduler(queue_buffer_size, nb_queues_per_port);

    // configure for the switch v1model
    m_thriftCommand = "psa_switch_CLI"; // default thrift command for v1model
    m_enableQueueingMetadata = true;    // enable queueing metadata for v1model

    add_component<bm::McSimplePreLAG>(m_pre);

    add_required_field("psa_ingress_parser_input_metadata", "ingress_port");
    add_required_field("psa_ingress_parser_input_metadata", "packet_path");

    add_required_field("psa_ingress_input_metadata", "ingress_port");
    add_required_field("psa_ingress_input_metadata", "packet_path");
    add_required_field("psa_ingress_input_metadata", "ingress_timestamp");
    add_required_field("psa_ingress_input_metadata", "parser_error");

    add_required_field("psa_ingress_output_metadata", "class_of_service");
    add_required_field("psa_ingress_output_metadata", "clone");
    add_required_field("psa_ingress_output_metadata", "clone_session_id");
    add_required_field("psa_ingress_output_metadata", "drop");
    add_required_field("psa_ingress_output_metadata", "resubmit");
    add_required_field("psa_ingress_output_metadata", "multicast_group");
    add_required_field("psa_ingress_output_metadata", "egress_port");

    add_required_field("psa_egress_parser_input_metadata", "egress_port");
    add_required_field("psa_egress_parser_input_metadata", "packet_path");

    add_required_field("psa_egress_input_metadata", "class_of_service");
    add_required_field("psa_egress_input_metadata", "egress_port");
    add_required_field("psa_egress_input_metadata", "packet_path");
    add_required_field("psa_egress_input_metadata", "instance");
    add_required_field("psa_egress_input_metadata", "egress_timestamp");
    add_required_field("psa_egress_input_metadata", "parser_error");

    add_required_field("psa_egress_output_metadata", "clone");
    add_required_field("psa_egress_output_metadata", "clone_session_id");
    add_required_field("psa_egress_output_metadata", "drop");

    add_required_field("psa_egress_deparser_input_metadata", "egress_port");

    force_arith_header("psa_ingress_parser_input_metadata");
    force_arith_header("psa_ingress_input_metadata");
    force_arith_header("psa_ingress_output_metadata");
    force_arith_header("psa_egress_parser_input_metadata");
    force_arith_header("psa_egress_input_metadata");
    force_arith_header("psa_egress_output_metadata");
    force_arith_header("psa_egress_deparser_input_metadata");

    ImportPsaExterns(); // Counter, Hash, InternetChecksum, Meter, Random

    CalculateScheduleTime();
}

P4CorePsa::~P4CorePsa()
{
    NS_LOG_FUNCTION(this << " Switch ID: " << m_p4SwitchId);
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
}

void
P4CorePsa::start_and_return_()
{
    NS_LOG_FUNCTION("Switch ID: " << m_p4SwitchId << " start (event-driven scheduler)");
    CheckQueueingMetadata();
    StartQueueScheduler();
    // The event-driven scheduler is triggered on-demand from Enqueue().
    // No initial polling event is scheduled.
}

// ---------------------------------------------------------------------------
// Event-driven scheduler
// ---------------------------------------------------------------------------

void
P4CorePsa::ScheduleEgressIfNeeded(uint32_t port)
{
    NS_LOG_FUNCTION(this << port);

    auto& pstate = m_portTxState[port];

    // Port busy and transfer buffer full: PortTxComplete() will re-trigger when
    // the link is free.
    if (!PortCanTakePacket(port, TransmitterFree(port)))
    {
        NS_LOG_DEBUG("PSA port " << port << " busy – deferring");
        return;
    }

    // Cancel any stale pending event and reschedule for the tightest time.
    if (P4simIsPending(pstate.pendingEvent))
    {
        Simulator::Cancel(pstate.pendingEvent);
        pstate.pendingEvent = EventId();
    }

    Time now = Simulator::Now();
    Time nextEligible = m_queueScheduler->GetNextDequeueTime(port);

    if (nextEligible == Time::Max())
    {
        NS_LOG_DEBUG("PSA port " << port << ": queue empty, not scheduling dequeue");
        return;
    }

    Time delay = (nextEligible > now) ? (nextEligible - now) : Time(0);

    NS_LOG_DEBUG("PSA port " << port << ": scheduling dequeue in " << delay.GetNanoSeconds()
                             << " ns");

    pstate.pendingEvent =
        Simulator::Schedule(delay, &P4CorePsa::EventDrivenEgressDequeue, this, port);
}

void
P4CorePsa::EventDrivenEgressDequeue(uint32_t port)
{
    NS_LOG_FUNCTION(this << port);

    auto& pstate = m_portTxState[port];
    pstate.pendingEvent = EventId();

    // A frame is still being serialised on this port and its transfer buffer
    // is full. The device calls PortTxComplete() when it is done, which retries
    // the dequeue.
    if (!PortCanTakePacket(port, TransmitterFree(port)))
    {
        NS_LOG_DEBUG("PSA port " << port << " still busy – PortTxComplete will retry");
        return;
    }

    // The queue scheduler picks the next packet of this port that may leave now
    std::unique_ptr<bm::Packet> bm_packet;
    size_t out_port = static_cast<size_t>(port);
    P4DequeueInfo info; // its queue, the packets left there, the output fields

    if (!m_queueScheduler->Dequeue(port, &bm_packet, &info))
    {
        NS_LOG_DEBUG("PSA port " << port << ": no eligible packet right now");
        Time now = Simulator::Now();
        Time nextEligible = m_queueScheduler->GetNextDequeueTime(port);
        if (nextEligible != Time::Max() && nextEligible > now)
        {
            pstate.pendingEvent = Simulator::Schedule(nextEligible - now,
                                                      &P4CorePsa::EventDrivenEgressDequeue,
                                                      this,
                                                      port);
        }
        return;
    }

    // ---- Run the PSA egress pipeline ----
    NS_LOG_FUNCTION("PSA egress processing for dequeued packet");
    bm::PHV* phv = bm_packet->get_phv();

    phv->reset();
    phv->get_field("psa_egress_parser_input_metadata.egress_port").set(out_port);
    phv->get_field("psa_egress_input_metadata.egress_timestamp").set(GetTimeStamp());

    bm::Parser* parser = this->get_parser("egress_parser");
    parser->parse(bm_packet.get());

    phv->get_field("psa_egress_input_metadata.egress_port")
        .set(phv->get_field("psa_egress_parser_input_metadata.egress_port"));
    phv->get_field("psa_egress_input_metadata.packet_path")
        .set(phv->get_field("psa_egress_parser_input_metadata.packet_path"));
    phv->get_field("psa_egress_input_metadata.parser_error").set(bm_packet->get_error_code().get());

    phv->get_field("psa_egress_output_metadata.clone").set(0);
    phv->get_field("psa_egress_output_metadata.drop").set(0);

    // What the scheduler tells the egress (GetOutputFields()): after the egress
    // parser, which may write the user metadata, so the egress control sees it
    for (size_t i = 0; i < m_outputFields.size(); i++)
    {
        if (!m_outputFields[i].empty())
        {
            phv->get_field(m_outputFields[i]).set(info.fields[i]);
        }
    }

    bm::Pipeline* egress_mau = this->get_pipeline("egress");
    egress_mau->apply(bm_packet.get());
    bm_packet->reset_exit();

    phv->get_field("psa_egress_deparser_input_metadata.egress_port")
        .set(phv->get_field("psa_egress_parser_input_metadata.egress_port"));

    bm::Deparser* deparser = this->get_deparser("egress_deparser");
    deparser->deparse(bm_packet.get());

    // EGRESS CLONING
    auto clone = phv->get_field("psa_egress_output_metadata.clone").get_uint();
    if (clone)
    {
        MirroringSessionConfig config;
        auto clone_session_id =
            phv->get_field("psa_egress_output_metadata.clone_session_id").get<int>();
        bool configured = GetMirroringSession(clone_session_id, &config);
        // The clone goes back into the egress queues: without end, no clone
        if (configured && CountReentry(*bm_packet))
        {
            NS_LOG_DEBUG("PSA: cloning packet after egress to session " << clone_session_id);
            std::unique_ptr<bm::Packet> packet_copy = bm_packet->clone_no_phv_ptr();
            // BMv2 does not copy the registers of a packet: set them, as v1model does
            RegisterAccess::clear_all(packet_copy.get());
            packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX,
                                      packet_copy->get_data_size());
            auto phv_copy = packet_copy->get_phv();
            phv_copy->reset_metadata();
            phv_copy->get_field("psa_egress_parser_input_metadata.packet_path")
                .set(PACKET_PATH_CLONE_E2E);
            if (config.mgid_valid)
                MultiCastPacket(packet_copy.get(), config.mgid, PACKET_PATH_CLONE_E2E, 0);
            if (config.egress_port_valid)
                Enqueue(config.egress_port, std::move(packet_copy));
        }
        else if (!configured)
        {
            NS_LOG_DEBUG("PSA: clone to unconfigured session " << clone_session_id
                                                               << " – no clone created");
        }
    }

    // DROP
    auto drop = phv->get_field("psa_egress_output_metadata.drop").get_uint();
    if (drop)
    {
        NS_LOG_DEBUG("PSA: dropping packet at end of egress");
        EgressDone(static_cast<uint32_t>(out_port));
        return;
    }

    // RECIRCULATE
    if (out_port == PSA_PORT_RECIRCULATE)
    {
        NS_LOG_DEBUG("PSA: recirculating packet");
        if (!CountReentry(*bm_packet))
        {
            // Recirculated without end at this point in time: dropped
            EgressDone(static_cast<uint32_t>(out_port));
            return;
        }
        phv->reset();
        phv->reset_header_stacks();
        phv->reset_metadata();
        phv->get_field("psa_ingress_parser_input_metadata.ingress_port").set(PSA_PORT_RECIRCULATE);
        phv->get_field("psa_ingress_parser_input_metadata.packet_path")
            .set(PACKET_PATH_RECIRCULATE);
        if (!AdmitToIngress(std::move(bm_packet)))
        {
            NS_LOG_WARN("Input buffer full, recirculated packet dropped");
        }
        EgressDone(static_cast<uint32_t>(out_port));
        return;
    }

    // ---- Transmit, or wait in the transfer buffer: the device calls
    // PortTxComplete() once the channel has serialised the frame ----
    NS_LOG_DEBUG("PSA port " << out_port << ": transmitting " << bm_packet->get_data_size()
                             << " B");

    uint16_t protocol = RegisterAccess::get_ns_protocol(bm_packet.get());
    int addr_index = RegisterAccess::get_ns_address(bm_packet.get());
    Ptr<Packet> ns_packet = this->ConvertToNs3Packet(std::move(bm_packet));
    SendOrBuffer(static_cast<uint32_t>(out_port), TransferFrame{ns_packet, protocol, addr_index});
}

bool
P4CorePsa::TransmitterFree(uint32_t port)
{
    if (m_portTxState[port].busy)
    {
        return false;
    }
    Ptr<SwitchedEthernetChannel> ch = m_switchNetDevice->GetPortChannel(port);
    return !(ch && ch->IsBusy(m_switchNetDevice->GetPortDeviceId(port)));
}

void
P4CorePsa::SendOrBuffer(uint32_t port, TransferFrame&& frame)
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
P4CorePsa::TransmitNext(uint32_t port)
{
    std::deque<TransferFrame>& buffer = m_transferBuffers[port];
    TransferFrame frame = std::move(buffer.front());
    buffer.pop_front();
    CheckPendingSwap(); // the last buffered frame may leave the switch now

    auto& pstate = m_portTxState[port];
    pstate.busy = true;
    if (!m_switchNetDevice->SendNs3Packet(frame.packet,
                                          static_cast<int>(port),
                                          frame.protocol,
                                          GetDestination(frame.addressIndex)))
    {
        // Dropped by the device: nothing is on the wire, free the port.
        pstate.txCompleteEvent = Simulator::ScheduleNow(&P4CorePsa::PortTxComplete, this, port);
    }
}

void
P4CorePsa::TransmitFromBuffer(uint32_t port)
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
P4CorePsa::EgressDone(uint32_t port)
{
    CheckPendingSwap(); // the egress dropped the packet, or it left for ingress
    NoteEgressDrop(port);
    if (m_queueScheduler->GetSize(port) > 0)
    {
        ScheduleEgressIfNeeded(port);
    }
}

void
P4CorePsa::PortTxComplete(uint32_t port)
{
    NS_LOG_FUNCTION(this << port);
    CheckPendingSwap(); // a frame left the port, or the device refused it
    auto& pstate = m_portTxState[port];
    pstate.busy = false;

    if (GetTransferBufferLength(port) > 0)
    {
        // The next frame waits in the transfer buffer: send it in this instant,
        // after the device has finished its end of transmission
        if (!P4simIsPending(pstate.bufferEvent))
        {
            pstate.bufferEvent = Simulator::ScheduleNow(&P4CorePsa::TransmitFromBuffer, this, port);
        }
    }
    else if (m_queueScheduler->GetSize(port) > 0)
    {
        NS_LOG_DEBUG("PSA port " << port << ": PortTxComplete – more packets queued");
        ScheduleEgressIfNeeded(port);
    }
    else
    {
        NS_LOG_DEBUG("PSA port " << port << ": PortTxComplete – queue empty, port idle");
    }
}

void
P4CorePsa::swap_notify_()
{
    NS_LOG_FUNCTION("p4_switch has been notified of a config swap");
    CheckQueueingMetadata();
}

void
P4CorePsa::reset_target_state_()
{
    NS_LOG_DEBUG("Resetting simple_switch target-specific state");
    get_component<bm::McSimplePreLAG>()->reset_state();
}

int
P4CorePsa::ReceivePacket(Ptr<Packet> packetIn,
                         int inPort,
                         uint16_t protocol,
                         const Address& destination)
{
    NS_LOG_FUNCTION(this);
    std::unique_ptr<bm::Packet> bm_packet = ConvertToBmPacket(packetIn, inPort);

    bm::PHV* phv = bm_packet->get_phv();
    int len = bm_packet.get()->get_data_size();
    bm_packet.get()->set_ingress_port(inPort);

    // many current p4 programs assume this
    // from psa spec - PSA does not mandate initialization of user-defined
    // metadata to known values as given as input to the ingress parser
    phv->reset_metadata();

    // setting ns3 specific metadata in packet register
    RegisterAccess::clear_all(bm_packet.get());
    RegisterAccess::set_ns_protocol(bm_packet.get(), protocol);
    int addr_index = GetAddressIndex(destination);
    RegisterAccess::set_ns_address(bm_packet.get(), addr_index);

    // TODO use appropriate enum member from JSON
    phv->get_field("psa_ingress_parser_input_metadata.packet_path").set(PACKET_PATH_NORMAL);
    phv->get_field("psa_ingress_parser_input_metadata.ingress_port").set(inPort);

    // using packet register 0 to store length, this register will be updated for
    // each add_header / remove_header primitive call
    bm_packet->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, len);

    uint64_t packetId = bm_packet->get_packet_id();
    if (!AdmitToIngress(std::move(bm_packet)))
    {
        // The pipeline is slower than the arriving traffic (see SwitchRate)
        ForgetArrival(packetId);
        NS_LOG_WARN("PSA Switch ID " << m_p4SwitchId << ": input buffer full, packet from port "
                                     << inPort << " dropped");
        m_switchNetDevice->NotifyMacRxDrop(packetIn);
        return -1;
    }
    NS_LOG_DEBUG("Packet received by P4CorePsa, Port: " << inPort << ", Packet ID: " << m_packetId
                                                        << ", Size: " << len << " bytes");
    return 0;
}

void
P4CorePsa::EnqueueNow(uint32_t egress_port, std::unique_ptr<bm::Packet>&& packet)
{
    packet->set_egress_port(egress_port);

    bm::PHV* phv = packet->get_phv();

    auto priority = phv->has_field("intrinsic_metadata.priority")
                        ? phv->get_field("intrinsic_metadata.priority").get<size_t>()
                        : 0u;
    if (priority >= m_nbQueuesPerPort)
    {
        NS_LOG_ERROR("Priority out of range, dropping packet");
        packet.reset();
        CheckPendingSwap(); // the switch may hold no packet now
        return;
    }

    // What the queue scheduler needs to know about the packet. As in a psa_switch
    // with priority queues (SSWITCH_PRIORITY_QUEUEING_ON), priority 0 is served
    // first: the strict-priority scheduler serves the highest queue first, so the
    // packet goes to queue nbQueues - 1 - priority. A PSA program has no priority
    // field, so all its packets go to the last queue: one FIFO per port, as the
    // stock psa_switch has.
    P4QueueMetadata meta;
    meta.priority = static_cast<uint32_t>(m_nbQueuesPerPort - 1 - priority);
    meta.timestamp = GetTimeStamp();
    meta.bytes = static_cast<uint32_t>(packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX));
    for (size_t i = 0; i < m_inputFields.size(); i++)
    {
        if (!m_inputFields[i].empty())
        {
            meta.fields[i] = phv->get_field(m_inputFields[i]).get<uint64_t>();
        }
    }

    std::unique_ptr<bm::Packet> pushedOut;
    if (!m_queueScheduler->Enqueue(egress_port, meta, packet, &pushedOut) || pushedOut)
    {
        // A full queue dropped the packet, or a queued one: the switch may hold
        // no packet now
        NS_LOG_DEBUG("PSA port " << egress_port << ": the output queues dropped a packet");
        pushedOut.reset();
        packet.reset();
        CheckPendingSwap();
    }
    else
    {
        NS_LOG_DEBUG("PSA packet enqueued, Port: " << egress_port << ", Priority: " << priority);
    }

    // Event-driven scheduler: trigger a dequeue attempt for this port.
    ScheduleEgressIfNeeded(egress_port);
}

bool
P4CorePsa::AdmitToIngress(std::unique_ptr<bm::Packet>&& packet)
{
    // bm::Queue::push_front() would wait for room, which never comes in ns-3
    if (input_buffer.size() >= m_inputBufferSize)
    {
        return false;
    }
    input_buffer.push_front(std::move(packet));
    StartIngress();
    return true;
}

size_t
P4CorePsa::GetNInputPackets() const
{
    return input_buffer.size();
}

void
P4CorePsa::HandleIngressPipeline()
{
    NS_LOG_FUNCTION(this);

    std::unique_ptr<bm::Packet> bm_packet;
    input_buffer.pop_back(&bm_packet);
    if (bm_packet == nullptr)
        return;

    bm::PHV* phv = bm_packet->get_phv();

    auto ingress_port = phv->get_field("psa_ingress_parser_input_metadata.ingress_port").get_uint();

    NS_LOG_INFO("Processing packet from port "
                << ingress_port << ", Packet ID: " << bm_packet->get_packet_id()
                << ", Size: " << bm_packet->get_data_size() << " bytes");

    /* Ingress cloning and resubmitting work on the packet before parsing.
         `buffer_state` contains the `data_size` field which tracks how many
         bytes are parsed by the parser ("lifted" into p4 headers). Here, we
         track the buffer_state prior to parsing so that we can put it back
         for packets that are cloned or resubmitted, same as in simple_switch.cpp
      */
    const bm::Packet::buffer_state_t packet_in_state = bm_packet->save_buffer_state();
    auto ingress_packet_size = bm_packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX);

    // The PSA specification says that for all packets, whether they
    // are new ones from a port, or resubmitted, or recirculated, the
    // ingress_timestamp should be the time near when the packet began
    // ingress processing.  This one place for assigning a value to
    // ingress_timestamp covers all cases.
    phv->get_field("psa_ingress_input_metadata.ingress_timestamp").set(GetTimeStamp());

    bm::Parser* parser = this->get_parser("ingress_parser");
    // With a target profile: what the packet does here sets when it reaches the queues
    IngressPass pass(*this, *bm_packet, "ingress_parser", "ingress");
    parser->parse(bm_packet.get());

    // pass relevant values from ingress parser
    // ingress_timestamp is already set above
    phv->get_field("psa_ingress_input_metadata.ingress_port")
        .set(phv->get_field("psa_ingress_parser_input_metadata.ingress_port"));
    phv->get_field("psa_ingress_input_metadata.packet_path")
        .set(phv->get_field("psa_ingress_parser_input_metadata.packet_path"));
    phv->get_field("psa_ingress_input_metadata.parser_error")
        .set(bm_packet->get_error_code().get());

    // set default metadata values according to PSA specification
    phv->get_field("psa_ingress_output_metadata.class_of_service").set(0);
    phv->get_field("psa_ingress_output_metadata.clone").set(0);
    phv->get_field("psa_ingress_output_metadata.drop").set(1);
    phv->get_field("psa_ingress_output_metadata.resubmit").set(0);
    phv->get_field("psa_ingress_output_metadata.multicast_group").set(0);

    bm::Pipeline* ingress_mau = this->get_pipeline("ingress");
    ingress_mau->apply(bm_packet.get());
    pass.IngressDone();
    bm_packet->reset_exit();

    const auto& f_ig_cos = phv->get_field("psa_ingress_output_metadata.class_of_service");
    const auto ig_cos = f_ig_cos.get_uint();

    // ingress cloning - each cloned packet is a copy of the packet as it entered the ingress parser
    //                 - dropped packets should still be cloned - do not move below drop
    auto clone = phv->get_field("psa_ingress_output_metadata.clone").get_uint();
    if (clone)
    {
        MirroringSessionConfig config;
        auto clone_session_id =
            phv->get_field("psa_ingress_output_metadata.clone_session_id").get<int>();
        auto is_session_configured = GetMirroringSession(clone_session_id, &config);

        if (is_session_configured)
        {
            NS_LOG_DEBUG("Cloning packet at ingress to session id " << clone_session_id);
            const bm::Packet::buffer_state_t packet_out_state = bm_packet->save_buffer_state();
            bm_packet->restore_buffer_state(packet_in_state);

            std::unique_ptr<bm::Packet> packet_copy = bm_packet->clone_no_phv_ptr();
            // BMv2 does not copy the registers of a packet: set them, as v1model does
            RegisterAccess::clear_all(packet_copy.get());
            packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, ingress_packet_size);
            auto phv_copy = packet_copy->get_phv();
            phv_copy->reset_metadata();
            phv_copy->get_field("psa_egress_parser_input_metadata.packet_path")
                .set(PACKET_PATH_CLONE_I2E);

            if (config.mgid_valid)
            {
                NS_LOG_DEBUG("Cloning packet to multicast group " << config.mgid);
                // TODO 0 as the last arg (for class_of_service) is currently a placeholder
                // implement cos into cloning session configs
                MultiCastPacket(packet_copy.get(), config.mgid, PACKET_PATH_CLONE_I2E, 0);
            }

            if (config.egress_port_valid)
            {
                NS_LOG_DEBUG("Cloning packet to egress port " << config.egress_port);
                Enqueue(config.egress_port, std::move(packet_copy));
            }

            bm_packet->restore_buffer_state(packet_out_state);
        }
        else
        {
            //   BMLOG_DEBUG_PKT (*packet,
            //                    "Cloning packet at ingress to unconfigured session id {} causes no
            //                    " "clone packets to be created", clone_session_id);
            NS_LOG_DEBUG("Cloning packet at ingress to unconfigured session id "
                         << clone_session_id << " causes no clone packets to be created");
        }
    }

    // drop - packets marked via the ingress_drop action
    auto drop = phv->get_field("psa_ingress_output_metadata.drop").get_uint();
    if (drop)
    {
        NS_LOG_DEBUG("Dropping packet at the end of ingress");
        return;
    }

    // resubmit - these packets get immediately resub'd to ingress, and skip
    //            deparsing, do not move below multicast or deparse
    auto resubmit = phv->get_field("psa_ingress_output_metadata.resubmit").get_uint();
    if (resubmit)
    {
        NS_LOG_DEBUG("Resubmitting packet");
        if (!CountReentry(*bm_packet))
        {
            return; // resubmitted without end at this point in time: dropped
        }

        bm_packet->restore_buffer_state(packet_in_state);
        phv->reset_metadata();
        phv->get_field("psa_ingress_parser_input_metadata.packet_path").set(PACKET_PATH_RESUBMIT);

        if (!AdmitToIngress(std::move(bm_packet)))
        {
            NS_LOG_WARN("Input buffer full, resubmitted packet dropped");
        }
        return;
    }

    bm::Deparser* deparser = this->get_deparser("ingress_deparser");
    deparser->deparse(bm_packet.get());

    auto& f_packet_path = phv->get_field("psa_egress_parser_input_metadata.packet_path");

    auto mgid = phv->get_field("psa_ingress_output_metadata.multicast_group").get_uint();
    if (mgid != 0)
    {
        //   BMLOG_DEBUG_PKT (*bm_packet, "Multicast requested for packet with multicast group {}",
        //   mgid);
        NS_LOG_DEBUG("Multicast requested for packet with multicast group " << mgid);
        // MulticastPacket (packet_copy.get (), config.mgid);
        MultiCastPacket(bm_packet.get(), mgid, PACKET_PATH_NORMAL_MULTICAST, ig_cos);
        return;
    }

    auto& f_instance = phv->get_field("psa_egress_input_metadata.instance");
    auto& f_eg_cos = phv->get_field("psa_egress_input_metadata.class_of_service");
    f_instance.set(0);
    // TODO use appropriate enum member from JSON
    f_eg_cos.set(ig_cos);

    f_packet_path.set(PACKET_PATH_NORMAL_UNICAST);
    auto egress_port = phv->get_field("psa_ingress_output_metadata.egress_port").get<uint32_t>();

    NS_LOG_DEBUG("Egress port is " << egress_port);
    Enqueue(egress_port, std::move(bm_packet));
}

bool
P4CorePsa::HandleEgressPipeline(size_t worker_id)
{
    NS_LOG_FUNCTION("PSA HandleEgressPipeline (delegates to event-driven dequeue)");

    bool any_queued = false;
    for (int i = 0; i < SSWITCH_VIRTUAL_QUEUE_NUM_PSA; i++)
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
P4CorePsa::MultiCastPacket(bm::Packet* packet,
                           unsigned int mgid,
                           PktInstanceTypePsa path,
                           unsigned int class_of_service)
{
    auto phv = packet->get_phv();
    const auto pre_out = m_pre->replicate({mgid});
    auto& f_eg_cos = phv->get_field("psa_egress_input_metadata.class_of_service");
    auto& f_instance = phv->get_field("psa_egress_input_metadata.instance");
    auto& f_packet_path = phv->get_field("psa_egress_parser_input_metadata.packet_path");
    auto packet_size = packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX);
    for (const auto& out : pre_out)
    {
        auto egress_port = out.egress_port;
        auto instance = out.rid;
        NS_LOG_DEBUG("Replicating packet on port " << egress_port << " with instance " << instance);
        f_eg_cos.set(class_of_service);
        f_instance.set(instance);
        // TODO use appropriate enum member from JSON
        f_packet_path.set(path);
        std::unique_ptr<bm::Packet> packet_copy = packet->clone_with_phv_ptr();
        // BMv2 does not copy the registers of a packet: set them, as v1model does
        RegisterAccess::clear_all(packet_copy.get());
        packet_copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, packet_size);
        Enqueue(egress_port, std::move(packet_copy));
    }
}

void
P4CorePsa::CalculateScheduleTime()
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
            NS_LOG_INFO("PSA Switch ID "
                        << m_p4SwitchId << ": link rate from port 0 = " << m_linkRateBps << " bps");
        }
        else
        {
            NS_LOG_DEBUG("PSA Switch ID " << m_p4SwitchId
                                          << ": no data rate on port 0; using default 1 Gbps");
        }
    }

    NS_LOG_DEBUG("Switch ID: " << m_p4SwitchId << " SwitchRate = " << m_switchRate
                               << " pps (0 = no limit), link rate = " << m_linkRateBps << " bps");
}

// The queue commands take the queue, as in a psa_switch with priority queues:
// priority p of the program is queue nbQueues - 1 - p (EnqueueNow())

int
P4CorePsa::SetEgressPriorityQueueDepth(size_t port, size_t priority, const size_t depth_pkts)
{
    return m_queueScheduler->SetCapacity(port, priority, depth_pkts);
}

int
P4CorePsa::SetEgressQueueDepth(size_t port, const size_t depth_pkts)
{
    return m_queueScheduler->SetPortCapacity(port, depth_pkts);
}

int
P4CorePsa::SetAllEgressQueueDepths(const size_t depth_pkts)
{
    return m_queueScheduler->SetAllCapacities(depth_pkts);
}

int
P4CorePsa::SetEgressPriorityQueueRate(size_t port, size_t priority, const uint64_t rate_pps)
{
    return m_queueScheduler->SetRate(port, priority, rate_pps);
}

int
P4CorePsa::SetEgressQueueRate(size_t port, const uint64_t rate_pps)
{
    return m_queueScheduler->SetPortRate(port, rate_pps);
}

int
P4CorePsa::SetAllEgressQueueRates(const uint64_t rate_pps)
{
    return m_queueScheduler->SetAllRates(rate_pps);
}

size_t
P4CorePsa::GetNQueuesPerPort() const
{
    return m_nbQueuesPerPort;
}

size_t
P4CorePsa::GetEgressPriorityQueueDepth(size_t port, size_t priority) const
{
    return m_queueScheduler->GetCapacity(port, priority);
}

uint64_t
P4CorePsa::GetEgressPriorityQueueRate(size_t port, size_t priority) const
{
    return m_queueScheduler->GetRate(port, priority);
}

} // namespace ns3
