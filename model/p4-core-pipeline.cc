/*
 * Copyright (c)
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation;
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 * Author: Jiasong Bai
 * Modified: Mingyu Ma<mingyu.ma@tu-dresden.de>
 */

#include "ns3/p4-core-pipeline.h"

#include "ns3/abort.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/register-access-v1model.h"
#include "ns3/simulator.h"

#include <iostream>

#undef LOG_INFO
#undef LOG_ERROR
#undef LOG_DEBUG
#undef LOG_WARN
#undef LOG_LOGIC

NS_LOG_COMPONENT_DEFINE("P4CoreV1modelPipeline");

namespace ns3
{

namespace
{

struct hash_ex_v1model_pipeline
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

struct bmv2_hash_v1model_pipeline
{
    uint64_t operator()(const char* buf, size_t s) const
    {
        return bm::hash::xxh64(buf, s);
    }
};

} // namespace

// if REGISTER_HASH calls placed in the anonymous namespace, some compiler can
// give an unused variable warning
REGISTER_HASH(hash_ex_v1model_pipeline);
REGISTER_HASH(bmv2_hash_v1model_pipeline);

P4CorePipeline::P4CorePipeline(P4SwitchNetDevice* netDevice, bool enableSwap)
    : P4SwitchCore(netDevice, enableSwap),
      m_packetId(0)
{
    // configure for the switch v1model
    m_thriftCommand = "simple_switch_CLI"; // default thrift command for v1model
    m_enableQueueingMetadata = false;      // disable queueing metadata for v1model

    // The packet replication engine of simple_switch: the runtime CLI and the
    // flow table loader find it as a component
    add_component<bm::McSimplePreLAG>(m_pre);

    add_required_field("standard_metadata", "ingress_port");
    add_required_field("standard_metadata", "packet_length");
    add_required_field("standard_metadata", "instance_type");
    add_required_field("standard_metadata", "egress_spec");
    add_required_field("standard_metadata", "egress_port");

    force_arith_header("standard_metadata");
    // force_arith_header("queueing_metadata"); // not supported queueing metadata
    force_arith_header("intrinsic_metadata");
}

P4CorePipeline::~P4CorePipeline()
{
    NS_LOG_FUNCTION(this);
    NS_LOG_INFO("Destroying P4CorePipeline.");
}

int
P4CorePipeline::ReceivePacket(Ptr<Packet> packetIn,
                              int inPort,
                              uint16_t protocol,
                              const Address& destination)
{
    NS_LOG_FUNCTION(this);

    std::unique_ptr<bm::Packet> bm_packet = ConvertToBmPacket(packetIn, inPort);

    bm::PHV* phv = bm_packet->get_phv();
    uint32_t len = bm_packet.get()->get_data_size();
    bm_packet.get()->set_ingress_port(inPort);

    phv->reset_metadata();
    // ns-3 metadata, read back in EnqueueNow()
    RegisterAccess::clear_all(bm_packet.get());
    RegisterAccess::set_ns_protocol(bm_packet.get(), protocol);
    RegisterAccess::set_ns_address(bm_packet.get(), GetAddressIndex(destination));
    phv->get_field("standard_metadata.ingress_port").set(inPort);
    bm_packet->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, len);
    phv->get_field("standard_metadata.packet_length").set(len);
    phv->get_field("standard_metadata.instance_type").set(PKT_INSTANCE_TYPE_NORMAL);

    Process(std::move(bm_packet));
    return 0;
}

void
P4CorePipeline::Process(std::unique_ptr<bm::Packet>&& packet)
{
    m_toIngress.push_back(std::move(packet));
    if (m_processing)
    {
        // A packet recirculated without a delay, from an egress pass that runs
        // now: the loop below takes it once that pass is over, so that the
        // passes do not nest
        return;
    }
    m_processing = true;
    m_passes = 0;
    while (!m_toIngress.empty())
    {
        std::unique_ptr<bm::Packet> next = std::move(m_toIngress.front());
        m_toIngress.pop_front();
        RunIngress(std::move(next));
    }
    m_processing = false;
}

void
P4CorePipeline::RunIngress(std::unique_ptr<bm::Packet>&& packet)
{
    if (!CountPass())
    {
        return;
    }
    bm::PHV* phv = packet->get_phv();
    bm::Parser* parser = this->get_parser("parser");
    bm::Pipeline* ingress_mau = this->get_pipeline("ingress");

    const uint32_t ingress_port = packet->get_ingress_port();
    const auto ingress_packet_size = packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX);
    // The parser pops the headers that it extracts; an ingress clone and a
    // resubmitted packet start again from the frame as it arrived
    const bm::Packet::buffer_state_t packet_in_state = packet->save_buffer_state();

    // With a target profile: what the packet does here sets when it reaches the
    // queues; the egress passes below run while the pass lasts, so that their
    // packets leave the pipeline at that time
    IngressPass pass(*this, *packet, "parser", "ingress");
    parser->parse(packet.get());
    ingress_mau->apply(packet.get());
    pass.IngressDone();

    packet->reset_exit();
    const uint32_t egress_spec = phv->get_field("standard_metadata.egress_spec").get_uint();
    auto clone_mirror_session_id = RegisterAccess::get_clone_mirror_session_id(packet.get());
    auto clone_field_list = RegisterAccess::get_clone_field_list(packet.get());
    int learn_id = RegisterAccess::get_lf_field_list(packet.get());
    unsigned int mgid = 0u;
    if (phv->has_field("intrinsic_metadata.mcast_grp"))
    {
        mgid = phv->get_field("intrinsic_metadata.mcast_grp").get_uint();
    }

    // INGRESS CLONE, as in simple_switch: a copy of the frame as it arrived,
    // parsed again, with the fields of the field list
    if (clone_mirror_session_id)
    {
        RegisterAccess::set_clone_mirror_session_id(packet.get(), 0);
        RegisterAccess::set_clone_field_list(packet.get(), 0);
        MirroringSessionConfig config;
        clone_mirror_session_id &= RegisterAccess::MIRROR_SESSION_ID_MASK;
        if (GetMirroringSession(static_cast<int>(clone_mirror_session_id), &config))
        {
            NS_LOG_DEBUG("Cloning packet at ingress to session " << clone_mirror_session_id);
            const bm::Packet::buffer_state_t packet_out_state = packet->save_buffer_state();
            packet->restore_buffer_state(packet_in_state);
            std::unique_ptr<bm::Packet> clone = packet->clone_no_phv_ptr();
            RegisterAccess::clear_all(clone.get());
            clone->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, ingress_packet_size);
            // Parsers can branch on the ingress port (BMv2 issue 795: other
            // standard metadata is not kept)
            clone->get_phv()->get_field("standard_metadata.ingress_port").set(ingress_port);
            parser->parse(clone.get());
            CopyFieldList(*packet, clone.get(), PKT_INSTANCE_TYPE_INGRESS_CLONE, clone_field_list);
            SendClone(config, std::move(clone));
            packet->restore_buffer_state(packet_out_state);
        }
    }

    // LEARNING
    if (learn_id > 0)
    {
        Learn(learn_id, *packet);
    }

    // RESUBMIT: the frame as it arrived passes the ingress again, at once,
    // instead of going on
    auto resubmit_flag = RegisterAccess::get_resubmit_flag(packet.get());
    if (resubmit_flag)
    {
        NS_LOG_DEBUG("Resubmitting packet");
        packet->restore_buffer_state(packet_in_state);
        RegisterAccess::set_resubmit_flag(packet.get(), 0);
        std::unique_ptr<bm::Packet> copy = packet->clone_no_phv_ptr();
        CopyFieldList(*packet, copy.get(), PKT_INSTANCE_TYPE_RESUBMIT, resubmit_flag);
        RegisterAccess::clear_all(copy.get());
        copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, ingress_packet_size);
        copy->get_phv()->get_field("standard_metadata.packet_length").set(ingress_packet_size);
        m_toIngress.push_back(std::move(copy));
    }
    // MULTICAST: one copy per port of the group; the packet itself goes nowhere
    else if (mgid != 0)
    {
        NS_LOG_DEBUG("Multicast to group " << mgid);
        phv->get_field("standard_metadata.instance_type").set(PKT_INSTANCE_TYPE_REPLICATION);
        Multicast(packet.get(), mgid);
    }
    // The ingress dropped the packet (mark_to_drop()): no egress, as in simple_switch
    else if (egress_spec == m_dropPort)
    {
        NS_LOG_DEBUG("Packet dropped at the end of the ingress");
    }
    else
    {
        phv->get_field("standard_metadata.instance_type").set(PKT_INSTANCE_TYPE_NORMAL);
        m_toEgress.emplace_back(egress_spec, std::move(packet));
    }

    // The egress of each packet that the pass sends on, in the order in which
    // simple_switch enqueues them (clones first); an egress clone joins the end
    while (!m_toEgress.empty())
    {
        auto [port, next] = std::move(m_toEgress.front());
        m_toEgress.pop_front();
        RunEgress(port, std::move(next));
    }
}

void
P4CorePipeline::RunEgress(uint32_t port, std::unique_ptr<bm::Packet>&& packet)
{
    if (!CountPass())
    {
        return;
    }
    bm::PHV* phv = packet->get_phv();
    bm::Pipeline* egress_mau = this->get_pipeline("egress");
    bm::Deparser* deparser = this->get_deparser("deparser");

    packet->set_egress_port(port);
    phv->get_field("standard_metadata.egress_port").set(port);
    phv->get_field("standard_metadata.egress_spec").set(0);
    phv->get_field("standard_metadata.packet_length")
        .set(packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX));

    egress_mau->apply(packet.get());

    // EGRESS CLONE, as in simple_switch: a copy of the packet as the egress
    // leaves it, with the fields of the field list and the rest of its metadata reset
    auto clone_mirror_session_id = RegisterAccess::get_clone_mirror_session_id(packet.get());
    auto clone_field_list = RegisterAccess::get_clone_field_list(packet.get());
    if (clone_mirror_session_id)
    {
        RegisterAccess::set_clone_mirror_session_id(packet.get(), 0);
        RegisterAccess::set_clone_field_list(packet.get(), 0);
        MirroringSessionConfig config;
        clone_mirror_session_id &= RegisterAccess::MIRROR_SESSION_ID_MASK;
        if (GetMirroringSession(static_cast<int>(clone_mirror_session_id), &config))
        {
            NS_LOG_DEBUG("Cloning packet at egress to session " << clone_mirror_session_id);
            std::unique_ptr<bm::Packet> clone = packet->clone_with_phv_reset_metadata_ptr();
            CopyFieldList(*packet, clone.get(), PKT_INSTANCE_TYPE_EGRESS_CLONE, clone_field_list);
            auto packet_size = packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX);
            RegisterAccess::clear_all(clone.get());
            clone->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, packet_size);
            SendClone(config, std::move(clone));
        }
    }

    // The egress dropped the packet (mark_to_drop() sets egress_spec)
    if (phv->get_field("standard_metadata.egress_spec").get_uint() == m_dropPort)
    {
        NS_LOG_DEBUG("Packet dropped at the end of the egress");
        return;
    }

    deparser->deparse(packet.get());

    // RECIRCULATE: the deparsed packet passes the pipeline again, once the
    // delay of this pass is over, instead of going to its port
    auto recirculate_flag = RegisterAccess::get_recirculate_flag(packet.get());
    if (recirculate_flag)
    {
        NS_LOG_DEBUG("Recirculating packet");
        RegisterAccess::set_recirculate_flag(packet.get(), 0);
        std::unique_ptr<bm::Packet> copy = packet->clone_no_phv_ptr();
        CopyFieldList(*packet, copy.get(), PKT_INSTANCE_TYPE_RECIRC, recirculate_flag);
        size_t packet_size = copy->get_data_size();
        RegisterAccess::clear_all(copy.get());
        copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, packet_size);
        copy->get_phv()->get_field("standard_metadata.packet_length").set(packet_size);
        copy->set_ingress_length(packet_size);
        EnqueueRecirculation(std::move(copy));
        return;
    }

    // Send the packet once the pipeline delay is over (see EnqueueNow())
    Enqueue(port, std::move(packet));
}

void
P4CorePipeline::SendClone(const MirroringSessionConfig& session,
                          std::unique_ptr<bm::Packet>&& clone)
{
    if (session.mgid_valid)
    {
        NS_LOG_DEBUG("Clone to multicast group " << session.mgid);
        Multicast(clone.get(), session.mgid);
    }
    if (session.egress_port_valid)
    {
        NS_LOG_DEBUG("Clone to egress port " << session.egress_port);
        m_toEgress.emplace_back(session.egress_port, std::move(clone));
    }
}

void
P4CorePipeline::Multicast(bm::Packet* packet, unsigned int mgid)
{
    bm::PHV* phv = packet->get_phv();
    // As on v1model
    NS_ABORT_MSG_IF(!phv->has_field("intrinsic_metadata.egress_rid"),
                    "Switch ID " << m_p4SwitchId
                                 << ": the P4 program has no field intrinsic_metadata.egress_rid");
    bm::Field& f_rid = phv->get_field("intrinsic_metadata.egress_rid");
    // As in simple_switch, the LAG hash of the P4 program (lag_hash in
    // standard_metadata) selects the member port of each LAG in the group
    uint64_t lag_hash = 0;
    if (phv->has_field("intrinsic_metadata.lag_hash"))
    {
        lag_hash = phv->get_field("intrinsic_metadata.lag_hash").get<uint64_t>();
    }
    const auto pre_out = m_pre->replicate({mgid, lag_hash});
    auto packet_size = packet->get_register(RegisterAccess::PACKET_LENGTH_REG_IDX);
    for (const auto& out : pre_out)
    {
        NS_LOG_DEBUG("Replicating packet on port " << out.egress_port);
        f_rid.set(out.rid);
        std::unique_ptr<bm::Packet> copy = packet->clone_with_phv_ptr();
        RegisterAccess::clear_all(copy.get());
        copy->set_register(RegisterAccess::PACKET_LENGTH_REG_IDX, packet_size);
        m_toEgress.emplace_back(out.egress_port, std::move(copy));
    }
}

void
P4CorePipeline::CopyFieldList(const bm::Packet& packet,
                              bm::Packet* copy,
                              PktInstanceType type,
                              int fieldListId)
{
    bm::PHV* phv_copy = copy->get_phv();
    phv_copy->reset_metadata();
    this->get_field_list(fieldListId)->copy_fields_between_phvs(phv_copy, packet.get_phv());
    phv_copy->get_field("standard_metadata.instance_type").set(type);
}

bool
P4CorePipeline::CountPass()
{
    if (++m_passes <= MAX_PASSES)
    {
        return true;
    }
    NS_LOG_DEBUG("Pass " << m_passes << " of one frame and its copies: packet dropped");
    if (!m_warnedPasses)
    {
        m_warnedPasses = true;
        std::cerr << "P4sim warning: switch " << m_p4SwitchId << ": a frame and its copies made "
                  << MAX_PASSES
                  << " passes through the pipeline core at one point in time; further copies "
                     "are dropped. Does the program resubmit, recirculate or clone without end?"
                  << std::endl;
    }
    return false;
}

void
P4CorePipeline::ReenterIngress(std::unique_ptr<bm::Packet>&& packet)
{
    Process(std::move(packet));
}

int
P4CorePipeline::receive_(uint32_t port_num, const char* buffer, int len)
{
    NS_LOG_FUNCTION(this << " Port: " << port_num << " Len: " << len);
    return 0;
}

void
P4CorePipeline::start_and_return_()
{
    NS_LOG_FUNCTION(this);
}

void
P4CorePipeline::swap_notify_()
{
    NS_LOG_FUNCTION("p4_switch has been notified of a config swap");
}

void
P4CorePipeline::reset_target_state_()
{
    NS_LOG_DEBUG("Resetting the target-specific state: the multicast groups");
    get_component<bm::McSimplePreLAG>()->reset_state();
}

void
P4CorePipeline::HandleIngressPipeline()
{
    NS_LOG_FUNCTION(this);
    NS_LOG_DEBUG("Dummy functions for handling ingress pipeline, use ReceivePacket instead");
}

bool
P4CorePipeline::HandleEgressPipeline(size_t workerId)
{
    NS_LOG_FUNCTION(this);
    NS_LOG_DEBUG("Dummy functions for handling egress pipeline, use ReceivePacket instead");
    return false;
}

void
P4CorePipeline::EnqueueNow(uint32_t egress_port, std::unique_ptr<bm::Packet>&& packet)
{
    // No egress queues: the packet goes to its port at once
    uint16_t protocol = RegisterAccess::get_ns_protocol(packet.get());
    int addr_index = RegisterAccess::get_ns_address(packet.get());
    Ptr<Packet> ns_packet = ConvertToNs3Packet(std::move(packet));
    m_switchNetDevice->SendNs3Packet(ns_packet,
                                     static_cast<int>(egress_port),
                                     protocol,
                                     GetDestination(addr_index));
}

} // namespace ns3
