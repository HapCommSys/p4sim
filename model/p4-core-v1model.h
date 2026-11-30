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

#include "ns3/p4-pifo-queue.h"
#include "ns3/p4-queue.h"
#include "ns3/p4-switch-core.h"
#include "ns3/p4-traffic-manager.h"
#include "ns3/switched-ethernet-channel.h"

#include <bm/bm_sim/counters.h>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>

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
    // the legacy output-queued path (egress_buffer + event-driven dequeue) and
    // NONE of the methods below have any effect.  When enabled via
    // SetEnableVoqFabric(true) before the switch starts, packets leaving the
    // ingress pipeline are steered into a P4TrafficManager (VOQ -> priority-first
    // fabric -> strict-priority egress) instead of egress_buffer.  The legacy
    // path is left fully intact for side-by-side comparison / review.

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
    /// @brief The capacity of an egress queue in packets (set_queue_depth); with
    ///        PIFOs, that of the port's PIFO for any priority
    size_t GetEgressPriorityQueueDepth(size_t port, size_t priority) const;
    /// @brief The rate of an egress queue in packets per second, 0 = no limit (set_queue_rate)
    uint64_t GetEgressPriorityQueueRate(size_t port, size_t priority) const;

    // === Programmable scheduling (QueueScheduler Pifo) ===

    /**
     * @brief Choose how the output queues pick the next packet of a port (the
     *        QueueScheduler, RankField and PifoDropPolicy attributes of
     *        P4SwitchNetDevice). Call it before the P4 program is loaded.
     *
     * With QUEUE_SCHEDULER_PIFO, each port has one PIFO of QueueBufferSize
     * packets instead of the priority queues: it sends the packet with the
     * smallest rank first, of equal ranks the one that came first. The rank is
     * the field \p rankField of the P4 program's metadata at the end of the
     * ingress; start_and_return_() and a program swap look it up by its name.
     * enq_qdepth and deq_qdepth count the packets of the port's PIFO.
     *
     * @param scheduler the scheduler
     * @param rankField the name of the rank field ("rank" for meta.rank)
     * @param dropPolicy what a full PIFO drops
     */
    void SetQueueScheduler(P4SwitchNetDevice::QueueScheduler scheduler,
                           const std::string& rankField,
                           P4SwitchNetDevice::PifoDropPolicy dropPolicy);

    /// @brief The rank field's name in the PHV ("scalars.<struct>.<field>"),
    ///        once the program is loaded; empty without PIFOs
    const std::string& GetRankField() const;

    /// @brief The packets that the PIFOs dropped, arriving or pushed out; 0
    ///        without PIFOs
    uint64_t GetPifoDrops() const;

    /**
     * @brief Find the rank field in a P4 program
     * @param config the BMv2 JSON of the program
     * @param rankName the RankField: "rank" finds "<struct type>.rank" of the user
     *        metadata, the full name "<struct type>.rank" that field alone
     * @param field gets its name in the PHV, "scalars.<struct type>.rank"
     * @return an error message (no such field, several, more than 64 bits);
     *         empty if \p field is set
     */
    static std::string FindRankField(const std::string& config,
                                     const std::string& rankName,
                                     std::string* field);

  protected:
    /**
     * @brief Add the "simple_switch" Thrift service, which simple_switch_CLI uses
     * for its own commands: mirroring_add, set_queue_depth, get_time_elapsed and
     * the like (defined in p4-core-v1model-thrift.cc)
     */
    void AddThriftServices() override;

    /**
     * @brief Maps an egress port to the worker thread index (single-threaded in ns-3).
     */
    struct EgressThreadMapper
    {
        explicit EgressThreadMapper(size_t nb_threads)
            : nb_threads(nb_threads)
        {
        }

        size_t operator()(size_t egress_port) const
        {
            return egress_port % nb_threads;
        }

        size_t nb_threads;
    };

  private:
    uint64_t m_packetId;
    uint64_t m_switchRate;

    Time m_timeInterval;       ///< Statistics logging interval
    double m_virtualQueueRate; ///< Per-queue rate (pps)

    size_t m_nbQueuesPerPort;
    uint64_t m_startTimestamp; ///< Simulation start timestamp

    static constexpr size_t m_nbEgressThreads = 1u;

    std::unique_ptr<InputBuffer> input_buffer;
    NSQueueingLogicPriRL<std::unique_ptr<bm::Packet>, EgressThreadMapper> egress_buffer;

    /// The PIFOs of the ports (QueueScheduler Pifo); null: the priority queues
    std::unique_ptr<PifoQueues<std::unique_ptr<bm::Packet>>> m_pifos;
    size_t m_queueBufferSize{0};                 ///< capacity of an output queue
    std::string m_rankFieldName;                 ///< the RankField as given
    std::string m_rankField;                     ///< its name in the PHV, once found
    std::set<std::string> m_pifoIgnoredCommands; ///< warned about once (see WarnPifoIgnores())

    /// Find the rank field in the loaded program; end the simulation if it has none
    void ResolveRankField();

    /// Print once per command that \p command does not apply to PIFOs
    void WarnPifoIgnores(const std::string& command);

    /// The packets waiting in the output queues of \p port
    size_t EgressQueueSize(uint32_t port) const;

    /// The packets in the queue a packet of \p port and \p priority is in (or
    /// goes to): enq_qdepth and deq_qdepth
    size_t EgressQueueDepth(uint32_t port, size_t priority) const;

    /// When the next packet of \p port may leave (rate limits); Time::Max() if none waits
    Time EgressNextTime(uint32_t port);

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
    /// instead of egress_buffer.  Default false keeps the legacy output-queued path.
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
