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

#ifndef P4_CORE_V1MODEL_PIPELINE_H
#define P4_CORE_V1MODEL_PIPELINE_H

#include "ns3/p4-queue.h"
#include "ns3/p4-switch-core.h"

#include <deque>
#include <string>
#include <utility>

namespace ns3
{

/**
 * @brief A P4 Pipeline Implementation to be wrapped in P4 Device,
 * using the v1model architecture, It does not contain any buffer, queueing metadata, time control
 * and scheduling models. It can only realize the calculation and processing functions of p4.
 * This implementation comes from: https://github.com/p4db/NS4-DEV
 *
 * Like simple_switch, it has a packet replication engine (multicast groups,
 * the mc_* commands of simple_switch_CLI), ingress and egress clones to
 * mirroring sessions, resubmit and recirculation. Without egress queues, the
 * egress runs right after the ingress, for the packet and each of its copies,
 * before the pipeline delay (see SetPipelineDelay()). A resubmitted packet
 * passes the ingress again at once; a recirculated one once the delay of its
 * pass is over, so that the delay adds up over its passes.
 */
class P4CorePipeline : public P4SwitchCore
{
  public:
    /**
     * @brief Construct a new P4 Core Pipeline object
     * @param netDevice P4 Switch Net Device
     * @param enableSwap enable swapping in run time
     */
    P4CorePipeline(P4SwitchNetDevice* netDevice, bool enableSwap);

    /**
     * @brief Destroy the P4 Core Pipeline object
     */
    ~P4CorePipeline();

    /**
     * @brief The instance types of standard_metadata, as in simple_switch
     */
    enum PktInstanceType
    {
        PKT_INSTANCE_TYPE_NORMAL,
        PKT_INSTANCE_TYPE_INGRESS_CLONE,
        PKT_INSTANCE_TYPE_EGRESS_CLONE,
        PKT_INSTANCE_TYPE_COALESCED,
        PKT_INSTANCE_TYPE_RECIRC,
        PKT_INSTANCE_TYPE_REPLICATION,
        PKT_INSTANCE_TYPE_RESUBMIT,
    };

    /// The passes, ingress and egress, that a frame and its copies make at one
    /// point in time at most: a program that resubmits, recirculates without a
    /// delay or clones without end would otherwise never let the simulation go
    /// on. Further copies are dropped, with a warning.
    static constexpr uint32_t MAX_PASSES = 4096;

    /**
     * @brief Receive a packet from the network and process with
     * the P4 pipeline: parser, ingress, egress, deparser, notication:
     * there is no queue buffer in this simple v1model pipeline
     *
     * @param packetIn the packet passed from the SwitchNetDevice
     * @param inPort the port where the packet is received
     * @param protocol the protocol of the packet
     * @param destination the destination address of the packet
     * @return int 0 if success
     */
    int ReceivePacket(Ptr<Packet> packetIn,
                      int inPort,
                      uint16_t protocol,
                      const Address& destination) override;

    /**
     * @brief [override, dummy] Receive a packet from the network
     */
    int receive_(uint32_t port_num, const char* buffer, int len) override;

    /**
     * @brief [override, dummy] Start the switch and return
     */
    void start_and_return_() override;

    /**
     * @brief [override, dummy] Notify the switch of a config swap
     */
    void swap_notify_() override;

    /**
     * @brief [override] Reset the target-specific state: the multicast groups
     */
    void reset_target_state_() override;

    /**
     * @brief [override, dummy] Handle the ingress pipeline
     */
    void HandleIngressPipeline() override;

    /**
     * @brief [override] Send a processed packet to its port. The core has no
     * egress queues; Enqueue() calls this once the pipeline delay is over.
     */
    void EnqueueNow(uint32_t egress_port, std::unique_ptr<bm::Packet>&& packet) override;

    /**
     * @brief [override, dummy] Handle the egress pipeline
     */
    bool HandleEgressPipeline(size_t workerId) override;

  protected:
    /**
     * @brief [override] A recirculated packet passes the pipeline again, now
     * that the delay of its last pass is over
     * @param packet the packet
     */
    void ReenterIngress(std::unique_ptr<bm::Packet>&& packet) override;

    /**
     * @brief [override] The "simple_switch" Thrift service, for the mirroring
     * commands of simple_switch_CLI; its queue commands change nothing here
     */
    void AddThriftServices() override;

  private:
    /**
     * @brief Run the pipeline for \p packet: its ingress pass and the egress
     * pass of each packet that leaves it, then the same for each copy that comes
     * back to the ingress meanwhile (resubmit, recirculation without a delay)
     * @param packet a packet for the ingress parser
     */
    void Process(std::unique_ptr<bm::Packet>&& packet);

    /**
     * @brief One ingress pass, then the egress pass of each packet that it sends
     * on: the packet, its ingress clones and its multicast copies
     * @param packet the packet
     */
    void RunIngress(std::unique_ptr<bm::Packet>&& packet);

    /**
     * @brief One egress pass; the packet then leaves the pipeline (after the
     * pipeline delay), to its port or back to the ingress (recirculation)
     * @param port the egress port
     * @param packet the packet
     */
    void RunEgress(uint32_t port, std::unique_ptr<bm::Packet>&& packet);

    /**
     * @brief Send a clone to its mirroring session: to the session's multicast
     * group and to its port, each that the session has
     * @param session the mirroring session
     * @param clone the clone
     */
    void SendClone(const MirroringSessionConfig& session, std::unique_ptr<bm::Packet>&& clone);

    /**
     * @brief The packet replication engine makes one copy of \p packet per port
     * of multicast group \p mgid, for the egress
     * @param packet the packet
     * @param mgid the multicast group
     */
    void Multicast(bm::Packet* packet, unsigned int mgid);

    /**
     * @brief Reset the metadata of \p copy, copy the fields of a field list from
     * \p packet into it and set its instance type
     * @param packet the packet
     * @param copy its copy
     * @param type the instance type of the copy
     * @param fieldListId the field list
     */
    void CopyFieldList(const bm::Packet& packet,
                       bm::Packet* copy,
                       PktInstanceType type,
                       int fieldListId);

    /**
     * @brief Count a pass of the current Process() call
     * @return false if the frame and its copies have made MAX_PASSES passes:
     *         the packet is dropped, with a warning the first time
     */
    bool CountPass();

    uint64_t m_packetId;                                 //!< Packet ID
    bool m_processing{false};                            //!< Process() runs
    uint32_t m_passes{0};                                //!< passes of the current Process() call
    bool m_warnedPasses{false};                          //!< CountPass() has warned
    std::deque<std::unique_ptr<bm::Packet>> m_toIngress; //!< packets for the next ingress passes
    /// The packets of the current ingress pass for their egress pass, with their ports
    std::deque<std::pair<uint32_t, std::unique_ptr<bm::Packet>>> m_toEgress;
};

} // namespace ns3

#endif // !P4_CORE_V1MODEL_PIPELINE_H