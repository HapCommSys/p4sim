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

#ifndef P4_CORE_V1MODEL_H
#define P4_CORE_V1MODEL_H

#include "ns3/p4-queue-scheduler.h"
#include "ns3/p4-queue.h"
#include "ns3/p4-switch-core.h"
#include "ns3/p4-traffic-manager.h"
#include "ns3/switched-ethernet-channel.h"

#include <bm/bm_sim/counters.h>
#include <bm/bm_sim/phv.h>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#define SSWITCH_VIRTUAL_QUEUE_NUM_V1MODEL 8

#undef LOG_INFO
#undef LOG_ERROR
#undef LOG_DEBUG
#undef LOG_WARN
#undef LOG_LOGIC

namespace ns3
{

class P4CoreV1model : public P4SwitchCore
{
  public:
    // === Constructor & Destructor ===
    P4CoreV1model(P4SwitchNetDevice* net_device,
                  bool enable_swap,
                  uint64_t packet_rate,
                  size_t input_buffer_size_low,
                  size_t input_buffer_size_high,
                  size_t queue_buffer_size,
                  size_t nb_queues_per_port = SSWITCH_VIRTUAL_QUEUE_NUM_V1MODEL);
    ~P4CoreV1model();

    /**
     * @brief Packet instance types used to distinguish processing paths.
     */
    enum PktInstanceTypeV1model
    {
        PKT_INSTANCE_TYPE_NORMAL,
        PKT_INSTANCE_TYPE_INGRESS_CLONE,
        PKT_INSTANCE_TYPE_EGRESS_CLONE,
        PKT_INSTANCE_TYPE_COALESCED,
        PKT_INSTANCE_TYPE_RECIRC,
        PKT_INSTANCE_TYPE_REPLICATION,
        PKT_INSTANCE_TYPE_RESUBMIT,
    };

    // === Packet Processing (P4SwitchCore overrides) ===
    int ReceivePacket(Ptr<Packet> packetIn,
                      int inPort,
                      uint16_t protocol,
                      const Address& destination) override;
    void swap_notify_() override;
    void ProgramSwapped() override;
    void start_and_return_() override;
    void reset_target_state_() override;
    void HandleIngressPipeline() override;
    size_t GetNInputPackets() const override;
    void EnqueueNow(uint32_t egress_port, std::unique_ptr<bm::Packet>&& packet) override;
    bool HandleEgressPipeline(size_t workerId) override;

    // === Scheduling ===
    void CalculateScheduleTime();
    void EventDrivenEgressDequeue(uint32_t port);
    void ScheduleEgressIfNeeded(uint32_t port);
    void PortTxComplete(uint32_t port);

    // === Optional VOQ + fabric Traffic Manager (opt-in, default OFF) ===
    //
    // Additive integration layer.  When disabled (the default), the switch uses
    // the output queues (the queue scheduler + event-driven dequeue) and
    // NONE of the methods below have any effect.  When enabled via
    // SetEnableVoqFabric(true) before the switch starts, packets leaving the
    // ingress pipeline are steered into a P4TrafficManager (VOQ -> priority-first
    // fabric -> strict-priority egress) instead of the output queues.  The
    // output queues are left fully intact for side-by-side comparison / review.

    /**
     * @brief Enable or disable the VOQ + fabric Traffic Manager path.
     *
     * Must be called before start_and_return_() (the TM is constructed there,
     * once the ports/link rate are known).  Default is disabled.
     */
    void SetEnableVoqFabric(bool enable);
    bool GetEnableVoqFabric() const;

    /** @brief The Traffic Manager instance, or nullptr if the VOQ path is off. */
    Ptr<P4TrafficManager> GetTrafficManager() const;

    // === Internal helpers ===
    void MulticastPacket(bm::Packet* packet, unsigned int mgid);
    void CopyFieldList(const std::unique_ptr<bm::Packet>& packet,
                       const std::unique_ptr<bm::Packet>& packetCopy,
                       PktInstanceTypeV1model copyType,
                       int fieldListId);

    // === Queue configuration ===
    int SetEgressPriorityQueueDepth(size_t port, size_t priority, size_t depthPkts);
    int SetEgressQueueDepth(size_t port, size_t depthPkts);
    int SetAllEgressQueueDepths(size_t depthPkts);
    int SetEgressPriorityQueueRate(size_t port, size_t priority, uint64_t ratePps);
    int SetEgressQueueRate(size_t port, uint64_t ratePps);
    int SetAllEgressQueueRates(uint64_t ratePps);

    /// @brief The number of priority queues per port
    size_t GetNQueuesPerPort() const;
    /// @brief The capacity of an egress queue in packets (set_queue_depth)
    size_t GetEgressPriorityQueueDepth(size_t port, size_t priority) const;
    /// @brief The rate of an egress queue in packets per second, 0 = no limit (set_queue_rate)
    uint64_t GetEgressPriorityQueueRate(size_t port, size_t priority) const;

    /**
     * @brief Replace the output queues by those of \p scheduler (the QueueScheduler
     * attribute of P4SwitchNetDevice), which this function configures with
     * QueueBufferSize and the number of priorities. Call it before the flow table
     * sets queue depths or rates, and before the switch starts. The default is a
     * P4StrictPriorityScheduler. The switch looks up the scheduler's input and
     * output fields (P4QueueScheduler::GetInputFields(), GetOutputFields()) when
     * it starts and after a program swap; it reads the input fields into each
     * packet's P4QueueMetadata, and writes the output fields before the egress.
     * @param scheduler the scheduler
     */
    void SetQueueScheduler(Ptr<P4QueueScheduler> scheduler);

    /// @brief The scheduler of the output queues
    Ptr<P4QueueScheduler> GetQueueScheduler() const;

    /// @brief The names in the PHV ("scalars.<struct type>.<field>") of the
    ///        scheduler's input fields, in its order, once the switch has started;
    ///        empty for a field without a name
    const std::vector<std::string>& GetSchedulerInputFields() const;

    /// @brief The names in the PHV of the scheduler's output fields, as
    ///        GetSchedulerInputFields()
    const std::vector<std::string>& GetSchedulerOutputFields() const;

    /**
     * @brief Find a field of the user metadata in a P4 program
     * @param config the BMv2 JSON of the program
     * @param name the name: "rank" finds "<struct type>.rank" of the user
     *        metadata, the full name "<struct type>.rank" that field alone
     * @param attribute the attribute that gave the name ("RankField"), for the message
     * @param field gets its name in the PHV, "scalars.<struct type>.rank"
     * @return an error message (no such field, several, more than 64 bits);
     *         empty if \p field is set
     */
    static std::string FindMetadataField(const std::string& config,
                                         const std::string& name,
                                         const std::string& attribute,
                                         std::string* field);

  protected:
    /**
     * @brief Add the "simple_switch" Thrift service, which simple_switch_CLI uses
     * for its own commands: mirroring_add, set_queue_depth, get_time_elapsed and
     * the like (defined in p4-core-v1model-thrift.cc)
     */
    void AddThriftServices() override;

  private:
    uint64_t m_packetId;
    uint64_t m_switchRate;

    Time m_timeInterval;       ///< Statistics logging interval
    double m_virtualQueueRate; ///< Per-queue rate (pps)

    size_t m_nbQueuesPerPort;
    uint64_t m_startTimestamp; ///< Simulation start timestamp

    std::unique_ptr<InputBuffer> input_buffer;

    size_t m_queueBufferSize;               ///< QueueBufferSize: capacity of an output queue
    Ptr<P4QueueScheduler> m_queueScheduler; ///< the output queues and their scheduler
    std::vector<std::string> m_inputFields; ///< the scheduler's input fields in the PHV
    std::vector<std::string> m_outputFields; ///< the scheduler's output fields in the PHV
    bool m_started{false};                   ///< start_and_return_() has run

    /// Look up the scheduler's input and output fields in the loaded program;
    /// end the simulation if one is missing
    void ResolveSchedulerFields();

    /// A field of the PHV, found by its name once per program: the index of its
    /// header in the PHV and its offset in the header. Every PHV of a program
    /// has the same headers, so these find the field in any of them without
    /// the string hash and map lookup of PHV::get_field(name).
    struct PhvField
    {
        int header{-1}; ///< the header's index in the PHV; -1: the program has no such field
        int offset{0};  ///< the field's offset in its header

        /// @return the program has the field
        bool Exists() const
        {
            return header >= 0;
        }

        /// @param phv a PHV of the program
        /// @return the field in \p phv
        bm::Field& In(bm::PHV* phv) const
        {
            return phv->get_field(static_cast<bm::header_id_t>(header), offset);
        }
    };

    /**
     * @brief What the core uses of the loaded program on every packet, found by
     * name once per program (Program()): its parser, pipelines and deparser, and
     * the standard, intrinsic and queueing metadata fields and the scheduler's
     * fields. A program swap makes the core find them again.
     */
    struct ProgramObjects
    {
        bool found{false};                  ///< found for the loaded program
        size_t headers{0};                  ///< the headers of the program's PHV (a check)
        bm::Parser* parser{nullptr};        ///< "parser"
        bm::Pipeline* ingress{nullptr};     ///< "ingress"
        bm::Pipeline* egress{nullptr};      ///< "egress"
        bm::Deparser* deparser{nullptr};    ///< "deparser"
        PhvField ingressPort;               ///< standard_metadata.ingress_port
        PhvField packetLength;              ///< standard_metadata.packet_length
        PhvField instanceType;              ///< standard_metadata.instance_type
        PhvField egressSpec;                ///< standard_metadata.egress_spec
        PhvField egressPort;                ///< standard_metadata.egress_port
        PhvField parserError;               ///< standard_metadata.parser_error
        PhvField checksumError;             ///< standard_metadata.checksum_error
        PhvField ingressTimestamp;          ///< intrinsic_metadata.ingress_global_timestamp
        PhvField egressTimestamp;           ///< intrinsic_metadata.egress_global_timestamp
        PhvField mcastGrp;                  ///< intrinsic_metadata.mcast_grp
        PhvField priority;                  ///< intrinsic_metadata.priority
        PhvField egressRid;                 ///< intrinsic_metadata.egress_rid
        PhvField lagHash;                   ///< intrinsic_metadata.lag_hash
        PhvField enqTimestamp;              ///< queueing_metadata.enq_timestamp
        PhvField enqQdepth;                 ///< queueing_metadata.enq_qdepth
        PhvField deqTimedelta;              ///< queueing_metadata.deq_timedelta
        PhvField deqQdepth;                 ///< queueing_metadata.deq_qdepth
        PhvField qid;                       ///< queueing_metadata.qid
        std::vector<PhvField> inputFields;  ///< the scheduler's input fields (m_inputFields)
        std::vector<PhvField> outputFields; ///< the scheduler's output fields (m_outputFields)
    };

    ProgramObjects m_program; ///< found for the loaded program, once a packet came

    /**
     * @param phv a PHV of the loaded program
     * @return the program's objects, found with \p phv if they are not yet
     */
    const ProgramObjects& Program(bm::PHV* phv);

    /**
     * @brief Find a field by name in a PHV
     * @param phv a PHV of the program
     * @param name the field's name, also an alias (intrinsic_metadata.*); empty: none
     * @return its header and offset; header -1 if the program has no such field
     */
    static PhvField FindField(bm::PHV* phv, const std::string& name);

    /**
     * @param field a field of the program
     * @param name its name, for the message
     * @return \p field; ends the simulation if the program has no such field
     */
    PhvField Required(PhvField field, std::string_view name) const;

    /**
     * @brief Put \p packet into the input buffer and let the ingress pipeline
     * take it as SwitchRate allows (see P4SwitchCore::StartIngress()).
     * @return false if the input buffer is full; the packet is then dropped
     */
    bool AdmitToIngress(InputBuffer::PacketType type, std::unique_ptr<bm::Packet>&& packet);

    // ---- Event-driven scheduler state ----

    /**
     * @brief Per-port transmission state.
     *
     * busy is set when a packet has been handed to the NetDevice and cleared
     * when the device reports the end of serialisation via PortTxComplete().
     * pendingEvent allows cancellation of a stale dequeue timer;
     * txCompleteEvent is the PortTxComplete() scheduled for a frame that the
     * device refused; bufferEvent is the TransmitFromBuffer() that PortTxComplete()
     * schedules; both are cancelled with the core.
     */
    struct PortTxState
    {
        bool busy{false};
        EventId pendingEvent{};
        EventId txCompleteEvent{};
        EventId bufferEvent{};
    };

    std::unordered_map<uint32_t, PortTxState> m_portTxState;

    /// Whether port \p port could send a frame now: it sends none, and its channel is free
    bool TransmitterFree(uint32_t port);

    /**
     * @brief A frame has passed the egress pipeline: append it to the port's
     * transfer buffer, send the oldest frame if the port is free, and let the
     * port take its next packet if there is room (see
     * P4SwitchCore::SetTransferBufferSize()).
     */
    void SendOrBuffer(uint32_t port, TransferFrame&& frame);

    /// Send the oldest frame of the port's transfer buffer; the port is busy until
    /// the device calls PortTxComplete()
    void TransmitNext(uint32_t port);

    /**
     * @brief Send the oldest frame of the port's transfer buffer if the port is
     * free, then let the port take its next packet. PortTxComplete() schedules it
     * in the same instant: the device calls PortTxComplete() from its end of
     * transmission, and does not expect a new frame from there.
     */
    void TransmitFromBuffer(uint32_t port);

    /**
     * @brief The egress pipeline dropped or recirculated a packet of \p port:
     * nothing goes to the port, which may take its next packet.
     */
    void EgressDone(uint32_t port);

    /// Link rate of port 0, read at startup: seeds the Traffic Manager's PortRate and
    /// appears in log messages. Serialisation is timed by each port's channel.
    uint64_t m_linkRateBps{1000000000ULL};

    // ---- VOQ + fabric Traffic Manager (opt-in) ----

    /// When true, HandleIngressPipeline's Enqueue() steers packets into m_trafficManager
    /// instead of the output queues.  Default false keeps the output queues.
    bool m_enableVoqFabric{false};

    /// The Traffic Manager (VOQ + fabric + egress).  Null unless m_enableVoqFabric.
    Ptr<P4TrafficManager> m_trafficManager;

    /// Steer a post-ingress bm::Packet into the Traffic Manager's VOQ.
    void EnqueueToTrafficManager(uint32_t egress_port, std::unique_ptr<bm::Packet>&& packet);

    /// TransmitCallback target: run egress pipeline + deparse + send for a packet
    /// the Traffic Manager has selected for transmission.
    void TmTransmit(uint32_t outPort, uint8_t priority, std::unique_ptr<TmPayload> payload);

    /// Datapath -> Traffic Manager completion hook.  Scheduled by TmTransmit()
    /// for the moment the output port finishes serialising the current frame;
    /// forwards to P4TrafficManager::NotifyEgressTxComplete() so the TM accounts
    /// for the frame (transmitted, dropped, or recirculated) and serves the next
    /// one.  \p outcome tells the TM what actually happened to the frame.
    void TmNotifyTxDone(uint32_t outPort, TmTxOutcome outcome);

    /// Schedule a TmNotifyTxDone() for \p outPort after \p delay, recording its
    /// EventId in m_pendingTxDone so the destructor can cancel it before the TM
    /// is disposed (a pending completion must never fire on a torn-down core).
    void ScheduleTmNotifyTxDone(uint32_t outPort, Time delay, TmTxOutcome outcome);

    /// Pending TmNotifyTxDone events, keyed by output port.  At most one frame
    /// is in flight per port in completion-driven egress, so at most one entry
    /// per port.  Cancelled in the destructor before m_trafficManager->Dispose().
    std::unordered_map<uint32_t, EventId> m_pendingTxDone;

    /// Bridge ports that are sending a frame of the TM: their device reports
    /// the end through PortTxComplete(), which then notifies the TM
    std::unordered_set<uint32_t> m_tmFrameOnBridgePort;
}; // class P4CoreV1model

} // namespace ns3

#endif // P4_CORE_V1MODEL_H
