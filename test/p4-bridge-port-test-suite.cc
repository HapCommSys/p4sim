// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

/*
 * Bridge ports: a P4 switch whose ports are ordinary ns-3 devices, mixed with a
 * switched-Ethernet port. Port 0 is a 10 Gbps switched-Ethernet link to host 0,
 * port 1 a 1 Gbps CSMA link to host 1, port 2 a 2.5 Gbps P4 point-to-point
 * link to host 2. Host 0 sends one frame per microsecond, alternately to hosts
 * 1 and 2, so that both bridge ports are congested: each must then send back
 * to back at its own line rate, i.e. every frame arrives one transmission time
 * after the previous one. Then host 1 sends a frame to host 2, and host 2 one
 * to host 1, through the switch: the switch receives on both bridge ports, and
 * its program forwards by the frames' destination MAC addresses.
 */

#include "ns3/core-module.h"
#include "ns3/csma-module.h"
#include "ns3/eth-net-device.h"
#include "ns3/network-module.h"
#include "ns3/p4-core-v1model.h"
#include "ns3/p4-p2p-helper.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4-traffic-manager.h"
#include "ns3/p4sim-ns3-compat.h"
#include "ns3/point-to-point-net-device.h"
#include "ns3/simple-channel.h"
#include "ns3/simple-net-device.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/test.h"

#include <cmath>

using namespace ns3;

namespace
{

constexpr uint32_t N_FRAMES = 20;
constexpr uint32_t PAYLOAD = 1000; ///< bytes

/// A frame as a host's PHY received it
struct Arrival
{
    Time time;
    uint32_t size; ///< bytes on the wire, headers included
};

/// Records a frame received by a host's PHY
void
RecordPhy(std::vector<Arrival>* arrivals, Ptr<const Packet> frame)
{
    arrivals->push_back({Simulator::Now(), frame->GetSize()});
}

/// Records the size of a frame a host passes up
void
RecordMac(std::vector<uint32_t>* sizes, Ptr<const Packet> packet)
{
    sizes->push_back(packet->GetSize());
}

/// Records when a device takes a frame (MacTx) or ends its transmission (PhyTxEnd)
void
RecordTime(std::vector<Time>* times, Ptr<const Packet>)
{
    times->push_back(Simulator::Now());
}

/// Counts a frame
void
CountFrame(uint32_t* count, Ptr<const Packet>)
{
    (*count)++;
}

/**
 * A SimpleNetDevice with a PhyTxDrop trace but no PhyTxEnd, as P4sim's
 * SwitchedEthernetHostDevice: it reports the frames it drops, not the end of
 * the ones it sends
 */
class DropTraceDevice : public SimpleNetDevice
{
  public:
    /// \return the TypeId
    static TypeId GetTypeId()
    {
        static TypeId tid =
            TypeId("ns3::P4BridgePortTestDropTraceDevice")
                .SetParent<SimpleNetDevice>()
                .SetGroupName("P4sim")
                .AddConstructor<DropTraceDevice>()
                .AddTraceSource("PhyTxDrop",
                                "A frame the device dropped (never fired here)",
                                MakeTraceSourceAccessor(&DropTraceDevice::m_phyTxDropTrace),
                                "ns3::Packet::TracedCallback");
        return tid;
    }

  private:
    TracedCallback<Ptr<const Packet>> m_phyTxDropTrace; ///< PhyTxDrop
};

/**
 * A SimpleNetDevice that reports the end of each frame it sends (PhyTxEnd)
 * and, while it is set to drop, drops each frame at once, inside SendFrom(),
 * as ns-3.39's CSMA device does on a detached link (PhyTxDrop; SendFrom()
 * still returns true)
 */
class SyncDropDevice : public SimpleNetDevice
{
  public:
    /// \return the TypeId
    static TypeId GetTypeId()
    {
        static TypeId tid =
            TypeId("ns3::P4BridgePortTestSyncDropDevice")
                .SetParent<SimpleNetDevice>()
                .SetGroupName("P4sim")
                .AddConstructor<SyncDropDevice>()
                .AddTraceSource("PhyTxEnd",
                                "The device has sent a frame",
                                MakeTraceSourceAccessor(&SyncDropDevice::m_phyTxEndTrace),
                                "ns3::Packet::TracedCallback")
                .AddTraceSource("PhyTxDrop",
                                "The device dropped a frame",
                                MakeTraceSourceAccessor(&SyncDropDevice::m_phyTxDropTrace),
                                "ns3::Packet::TracedCallback");
        return tid;
    }

    /// \param dropping drop each frame inside SendFrom() (true) or send it (false)
    void SetDropping(bool dropping)
    {
        m_dropping = dropping;
    }

    bool SendFrom(Ptr<Packet> packet,
                  const Address& source,
                  const Address& dest,
                  uint16_t protocolNumber) override
    {
        if (m_dropping)
        {
            m_phyTxDropTrace(packet);
            return true;
        }
        if (!SimpleNetDevice::SendFrom(packet, source, dest, protocolNumber))
        {
            return false;
        }
        // Without a data rate the frame takes no time
        Simulator::ScheduleNow(&SyncDropDevice::TxEnd, this, packet);
        return true;
    }

  private:
    /// Fires PhyTxEnd for \p packet
    void TxEnd(Ptr<const Packet> packet)
    {
        m_phyTxEndTrace(packet);
    }

    bool m_dropping{false};                             ///< see SetDropping()
    TracedCallback<Ptr<const Packet>> m_phyTxEndTrace;  ///< PhyTxEnd
    TracedCallback<Ptr<const Packet>> m_phyTxDropTrace; ///< PhyTxDrop
};

/**
 * A SimpleNetDevice whose link can be down, and that reports the end of each
 * frame it sends (PhyTxEnd). ns-3.49's CSMA device asserts when it gets a
 * frame while its link is down; this one counts such frames.
 */
class LinkDownDevice : public SimpleNetDevice
{
  public:
    /// \return the TypeId
    static TypeId GetTypeId()
    {
        static TypeId tid =
            TypeId("ns3::P4BridgePortTestLinkDownDevice")
                .SetParent<SimpleNetDevice>()
                .SetGroupName("P4sim")
                .AddConstructor<LinkDownDevice>()
                .AddTraceSource("PhyTxEnd",
                                "The device has sent a frame",
                                MakeTraceSourceAccessor(&LinkDownDevice::m_phyTxEndTrace),
                                "ns3::Packet::TracedCallback");
        return tid;
    }

    /// \param up whether the link is up
    void SetLinkUp(bool up)
    {
        m_linkUp = up;
    }

    bool IsLinkUp() const override
    {
        return m_linkUp;
    }

    /// \return the frames the device got while its link was down
    uint32_t GetNFramesWhileDown() const
    {
        return m_framesWhileDown;
    }

    bool SendFrom(Ptr<Packet> packet,
                  const Address& source,
                  const Address& dest,
                  uint16_t protocolNumber) override
    {
        if (!m_linkUp)
        {
            m_framesWhileDown++;
            return false;
        }
        if (!SimpleNetDevice::SendFrom(packet, source, dest, protocolNumber))
        {
            return false;
        }
        // Without a data rate the frame takes no time
        Simulator::ScheduleNow(&LinkDownDevice::TxEnd, this, packet);
        return true;
    }

  private:
    /// Fires PhyTxEnd for \p packet
    void TxEnd(Ptr<const Packet> packet)
    {
        m_phyTxEndTrace(packet);
    }

    bool m_linkUp{true};                               ///< see SetLinkUp()
    uint32_t m_framesWhileDown{0};                     ///< see GetNFramesWhileDown()
    TracedCallback<Ptr<const Packet>> m_phyTxEndTrace; ///< PhyTxEnd
};

} // namespace

/// See the file comment
class BridgePortTestCase : public TestCase
{
  public:
    /// \param voq EnableVoqFabric (v1model)
    BridgePortTestCase(const std::string& archName, uint32_t arch, bool voq = false)
        : TestCase(archName + (voq ? ", VOQ fabric" : "") +
                   ": congested CSMA and point-to-point bridge ports send back to back"),
          m_archName(archName),
          m_arch(arch),
          m_voq(voq)
    {
    }

  private:
    void DoRun() override;

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    /// Host 0 sends one frame to \p dst
    void SendFromHost0(Mac48Address dst);

    /// Host 1 sends one frame to \p dst
    void SendFromHost1(Mac48Address dst);

    /// Host 2 sends one frame to \p dst
    void SendFromHost2(Mac48Address dst);

    std::string m_archName;
    uint32_t m_arch;
    bool m_voq; ///< EnableVoqFabric
    Ptr<SwitchedEthernetHostDevice> m_host0;
    Ptr<NetDevice> m_host1; ///< CSMA
    Ptr<NetDevice> m_host2; ///< P4 point-to-point
    std::vector<Arrival> m_phy1;
    std::vector<Arrival> m_phy2;
    std::vector<uint32_t> m_mac1; ///< sizes host 1 passes up
    std::vector<Time> m_taken[2]; ///< when the switch's CSMA and P2P port devices took a frame
    std::vector<Time> m_sent[2];  ///< when they ended its transmission
};

void
BridgePortTestCase::SendFromHost0(Mac48Address dst)
{
    m_host0->Send(Create<Packet>(PAYLOAD), dst, 0x88b5);
}

void
BridgePortTestCase::SendFromHost1(Mac48Address dst)
{
    m_host1->Send(Create<Packet>(PAYLOAD), dst, 0x88b5);
}

void
BridgePortTestCase::SendFromHost2(Mac48Address dst)
{
    m_host2->Send(Create<Packet>(PAYLOAD), dst, 0x88b5);
}

void
BridgePortTestCase::DoRun()
{
    SetDataDir(NS_TEST_SOURCEDIR);
    Ptr<Node> switchNode = CreateObject<Node>();
    Ptr<Node> node0 = CreateObject<Node>();
    Ptr<Node> node1 = CreateObject<Node>();
    Ptr<Node> node2 = CreateObject<Node>();

    Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
    sw->SetAttribute("P4SwitchArch", UintegerValue(m_arch));
    sw->SetAttribute("JsonPath",
                     StringValue(CreateDataDirFilename("p4src/egress_ports/egress_ports_" +
                                                       m_archName + ".json")));
    sw->SetAttribute("FlowTablePath", StringValue(""));
    sw->SetAttribute("EnableVoqFabric", BooleanValue(m_voq));
    switchNode->AddDevice(sw);

    // Port 0: switched Ethernet, 10 Gbps
    Ptr<SwitchedEthernetChannel> channel = CreateObject<SwitchedEthernetChannel>();
    channel->SetAttribute("DataRate", DataRateValue(DataRate("10Gbps")));
    sw->Attach(channel);
    m_host0 = CreateObject<SwitchedEthernetHostDevice>();
    m_host0->SetAddress(Mac48Address("00:00:00:00:00:10"));
    node0->AddDevice(m_host0);
    m_host0->Attach(channel);

    // Port 1: CSMA, 1 Gbps
    CsmaHelper csma;
    csma.SetChannelAttribute("DataRate", StringValue("1Gbps"));
    NetDeviceContainer csmaDevs = csma.Install(NodeContainer(switchNode, node1));
    sw->AddBridgePort(csmaDevs.Get(0));
    m_host1 = csmaDevs.Get(1);
    m_host1->SetAddress(Mac48Address("00:00:00:00:00:01"));

    // Port 2: P4 point-to-point, 2.5 Gbps
    P4PointToPointHelper p2p;
    p2p.SetDeviceAttribute("DataRate", StringValue("2.5Gbps"));
    NetDeviceContainer p2pDevs = p2p.Install(switchNode, node2);
    sw->AddBridgePort(p2pDevs.Get(0));
    m_host2 = p2pDevs.Get(1);
    m_host2->SetAddress(Mac48Address("00:00:00:00:00:02"));

    m_host1->TraceConnectWithoutContext("PhyRxEnd", MakeBoundCallback(&RecordPhy, &m_phy1));
    m_host2->TraceConnectWithoutContext("PhyRxEnd", MakeBoundCallback(&RecordPhy, &m_phy2));
    m_host1->TraceConnectWithoutContext("MacRx", MakeBoundCallback(&RecordMac, &m_mac1));
    Ptr<NetDevice> switchPorts[2] = {csmaDevs.Get(0), p2pDevs.Get(0)};
    for (int i = 0; i < 2; i++)
    {
        switchPorts[i]->TraceConnectWithoutContext("MacTx",
                                                   MakeBoundCallback(&RecordTime, &m_taken[i]));
        switchPorts[i]->TraceConnectWithoutContext("PhyTxEnd",
                                                   MakeBoundCallback(&RecordTime, &m_sent[i]));
    }
    sw->Initialize();

    NS_TEST_EXPECT_MSG_EQ(sw->GetNPorts(), 3, "The switch does not have 3 ports");
    NS_TEST_EXPECT_MSG_EQ(sw->GetPortDataRate(0), DataRate("10Gbps"), "Rate of port 0");
    NS_TEST_EXPECT_MSG_EQ(sw->GetPortDataRate(1), DataRate("1Gbps"), "Rate of the CSMA port");
    NS_TEST_EXPECT_MSG_EQ(sw->GetPortDataRate(2), DataRate("2.5Gbps"), "Rate of the P2P port");

    // One frame per microsecond, alternately to host 1 and host 2: a frame takes
    // 8.1 us on port 1 and 3.2 us on port 2, so both ports are congested
    for (uint32_t k = 0; k < N_FRAMES; k++)
    {
        Mac48Address dst((k % 2 == 0) ? "00:00:00:00:00:01" : "00:00:00:00:00:02");
        Simulator::Schedule(MicroSeconds(1 + k), &BridgePortTestCase::SendFromHost0, this, dst);
    }
    // Then host 1 sends a frame to host 2: it enters the switch on bridge port 1
    Simulator::Schedule(MilliSeconds(1),
                        &BridgePortTestCase::SendFromHost1,
                        this,
                        Mac48Address("00:00:00:00:00:02"));
    // And host 2 one to host 1: it enters on the point-to-point port, and the
    // program sends it to port 1 only if it sees the frame's destination
    Simulator::Schedule(MilliSeconds(2),
                        &BridgePortTestCase::SendFromHost2,
                        this,
                        Mac48Address("00:00:00:00:00:01"));
    Simulator::Stop(MilliSeconds(10));
    Simulator::Run();

    // A CSMA device waits 96 bit times between two frames (CsmaNetDevice::Attach())
    Time csmaGap = DataRate("1Gbps").CalculateBytesTxTime(96 / 8);

    // ns-3's CSMA device rounds each frame's time to 1 ns. The P4 point-to-point
    // device keeps the exact times: a frame takes 3244.8 ns on port 2, and each
    // arrival lies within 1 ns of its exact time.
    struct
    {
        const char* name;
        const std::vector<Arrival>& arrivals;
        DataRate rate;
        Time gap;
        uint32_t expected;
        bool exact;
    } ports[] = {{"CSMA port", m_phy1, DataRate("1Gbps"), csmaGap, N_FRAMES / 2 + 1, false},
                 {"P2P port", m_phy2, DataRate("2.5Gbps"), Time(0), N_FRAMES / 2 + 1, true}};

    for (const auto& port : ports)
    {
        NS_TEST_EXPECT_MSG_EQ(port.arrivals.size(), port.expected, port.name << ": frames lost");
        double exactNs = 0; // exact time from the first arrival to frame k
        for (size_t k = 1; k < port.arrivals.size() && k < N_FRAMES / 2; k++)
        {
            if (port.exact)
            {
                exactNs += port.arrivals[k - 1].size * 8.0 /
                           static_cast<double>(port.rate.GetBitRate()) * 1e9;
                double error =
                    (port.arrivals[k].time - port.arrivals[0].time).GetNanoSeconds() - exactNs;
                NS_TEST_EXPECT_MSG_LT_OR_EQ(std::abs(error),
                                            1.0,
                                            port.name << ": frame " << k << " not back to back");
                continue;
            }
            Time expected = port.rate.CalculateBytesTxTime(port.arrivals[k - 1].size) + port.gap;
            NS_TEST_EXPECT_MSG_EQ(port.arrivals[k].time - port.arrivals[k - 1].time,
                                  expected,
                                  port.name << ": frame " << k << " not back to back");
        }
    }
    // Host 1 gets its frames as sent: the payload with one Ethernet header and
    // trailer (MacRx shows the frame before the CSMA device removes them)
    NS_TEST_EXPECT_MSG_EQ(m_mac1.size(),
                          N_FRAMES / 2 + 1,
                          "Host 1 passed up the wrong number of frames");
    for (uint32_t size : m_mac1)
    {
        NS_TEST_EXPECT_MSG_EQ(size, PAYLOAD + 14 + 4, "Host 1 got a frame of the wrong size");
    }
    // The switch hands a port's device its next frame only once the device has
    // reported the end of the last one (a CSMA device reports it before its
    // gap, and the next frame waits out the gap in the device)
    const char* names[2] = {"CSMA port", "P2P port"};
    for (int i = 0; i < 2; i++)
    {
        NS_TEST_EXPECT_MSG_EQ(m_taken[i].size(),
                              N_FRAMES / 2 + 1,
                              names[i] << ": frames the device took");
        NS_TEST_EXPECT_MSG_EQ(m_sent[i].size(),
                              N_FRAMES / 2 + 1,
                              names[i] << ": frames the device sent");
        for (size_t k = 1; k < m_taken[i].size() && k <= m_sent[i].size(); k++)
        {
            NS_TEST_EXPECT_MSG_GT_OR_EQ(m_taken[i][k],
                                        m_sent[i][k - 1],
                                        names[i] << ": frame " << k
                                                 << " handed over before the last one was sent");
        }
    }
    if (m_voq)
    {
        // All frames went through the VOQ fabric's traffic manager: host 0's,
        // and one each way between hosts 1 and 2
        auto core = dynamic_cast<P4CoreV1model*>(sw->GetCore());
        NS_TEST_ASSERT_MSG_EQ((core && core->GetTrafficManager()), true, "No traffic manager");
        const P4TrafficManager::TmStats& stats = core->GetTrafficManager()->GetStats();
        NS_TEST_EXPECT_MSG_EQ(stats.totalTransmitted,
                              N_FRAMES + 2,
                              "Frames the traffic manager sent");
        NS_TEST_EXPECT_MSG_EQ(stats.totalDropped, 0, "Frames the traffic manager dropped");
    }
}

/**
 * A bridge port whose device drops frames at once, inside SendFrom() (a
 * SyncDropDevice; ns-3.39's CSMA device does so on a detached link). Host 0
 * sends 3 frames to host 1 while the device drops, and 3 more after: the port
 * must take up sending again, and host 1 get these 3.
 */
class BridgePortSyncDropTestCase : public TestCase
{
  public:
    /// \param voq EnableVoqFabric (v1model)
    explicit BridgePortSyncDropTestCase(bool voq)
        : TestCase(std::string(voq ? "v1model, VOQ fabric" : "v1model") +
                   ": a bridge port sends again after its device dropped frames in SendFrom()"),
          m_voq(voq)
    {
    }

  private:
    void DoRun() override;

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    /// Counts a frame that host 1 receives
    bool Receive(Ptr<NetDevice>, Ptr<const Packet>, uint16_t, const Address&)
    {
        m_received++;
        return true;
    }

    /// Host 0 sends one frame to host 1
    void Send()
    {
        m_host0->Send(Create<Packet>(PAYLOAD), Mac48Address("00:00:00:00:00:01"), 0x88b5);
    }

    bool m_voq; ///< EnableVoqFabric
    Ptr<SwitchedEthernetHostDevice> m_host0;
    uint32_t m_received{0}; ///< frames host 1 received
    uint32_t m_dropped{0};  ///< frames the port's device dropped (PhyTxDrop)
};

void
BridgePortSyncDropTestCase::DoRun()
{
    SetDataDir(NS_TEST_SOURCEDIR);
    Ptr<Node> switchNode = CreateObject<Node>();
    Ptr<Node> node0 = CreateObject<Node>();
    Ptr<Node> node1 = CreateObject<Node>();

    Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
    sw->SetAttribute(
        "JsonPath",
        StringValue(CreateDataDirFilename("p4src/egress_ports/egress_ports_v1model.json")));
    sw->SetAttribute("FlowTablePath", StringValue(""));
    sw->SetAttribute("EnableVoqFabric", BooleanValue(m_voq));
    switchNode->AddDevice(sw);

    Ptr<SwitchedEthernetChannel> channel = CreateObject<SwitchedEthernetChannel>();
    channel->SetAttribute("DataRate", DataRateValue(DataRate("10Gbps")));
    sw->Attach(channel);
    m_host0 = CreateObject<SwitchedEthernetHostDevice>();
    m_host0->SetAddress(Mac48Address("00:00:00:00:00:10"));
    node0->AddDevice(m_host0);
    m_host0->Attach(channel);

    Ptr<SimpleChannel> simple = CreateObject<SimpleChannel>();
    Ptr<SyncDropDevice> port = CreateObject<SyncDropDevice>();
    Ptr<SimpleNetDevice> host1 = CreateObject<SimpleNetDevice>();
    port->SetAddress(Mac48Address("00:00:00:00:00:20"));
    host1->SetAddress(Mac48Address("00:00:00:00:00:01"));
    port->SetChannel(simple);
    host1->SetChannel(simple);
    switchNode->AddDevice(port);
    node1->AddDevice(host1);
    sw->AddBridgePort(port);
    host1->SetReceiveCallback(MakeCallback(&BridgePortSyncDropTestCase::Receive, this));
    port->TraceConnectWithoutContext("PhyTxDrop", MakeBoundCallback(&CountFrame, &m_dropped));
    sw->Initialize();

    port->SetDropping(true);
    for (uint32_t k = 0; k < 3; k++)
    {
        Simulator::Schedule(MicroSeconds(1 + k), &BridgePortSyncDropTestCase::Send, this);
    }
    Simulator::Schedule(MicroSeconds(50), &SyncDropDevice::SetDropping, port, false);
    for (uint32_t k = 0; k < 3; k++)
    {
        Simulator::Schedule(MicroSeconds(100 + k), &BridgePortSyncDropTestCase::Send, this);
    }
    Simulator::Stop(MilliSeconds(10));
    Simulator::Run();

    NS_TEST_EXPECT_MSG_EQ(m_dropped, 3, "Frames the port's device dropped");
    NS_TEST_EXPECT_MSG_EQ(m_received, 3, "Frames host 1 got after the drops");
    if (m_voq)
    {
        // The traffic manager took account of all 6 frames
        auto core = dynamic_cast<P4CoreV1model*>(sw->GetCore());
        NS_TEST_ASSERT_MSG_EQ((core && core->GetTrafficManager()), true, "No traffic manager");
        const P4TrafficManager::TmStats& stats = core->GetTrafficManager()->GetStats();
        NS_TEST_EXPECT_MSG_EQ(stats.totalTransmitted + stats.totalDropped,
                              6,
                              "Frames the traffic manager handled");
    }
}

/**
 * A bridge port whose device's link is down (a LinkDownDevice). Host 0 sends 3
 * frames to host 1 while the link is down: the switch drops them (MacTxDrop)
 * without handing them to the device, and the port stays free, so host 1 gets
 * the 3 frames that host 0 sends after the link is up again.
 */
class BridgePortLinkDownTestCase : public TestCase
{
  public:
    /// \param voq EnableVoqFabric (v1model)
    explicit BridgePortLinkDownTestCase(bool voq)
        : TestCase(std::string(voq ? "v1model, VOQ fabric" : "v1model") +
                   ": a bridge port whose link is down drops its frames and stays free"),
          m_voq(voq)
    {
    }

  private:
    void DoRun() override;

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    /// Counts a frame that host 1 receives
    bool Receive(Ptr<NetDevice>, Ptr<const Packet>, uint16_t, const Address&)
    {
        m_received++;
        return true;
    }

    /// Host 0 sends one frame to host 1
    void Send()
    {
        m_host0->Send(Create<Packet>(PAYLOAD), Mac48Address("00:00:00:00:00:01"), 0x88b5);
    }

    bool m_voq; ///< EnableVoqFabric
    Ptr<SwitchedEthernetHostDevice> m_host0;
    uint32_t m_received{0}; ///< frames host 1 received
};

void
BridgePortLinkDownTestCase::DoRun()
{
    SetDataDir(NS_TEST_SOURCEDIR);
    Ptr<Node> switchNode = CreateObject<Node>();
    Ptr<Node> node0 = CreateObject<Node>();
    Ptr<Node> node1 = CreateObject<Node>();

    Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
    sw->SetAttribute(
        "JsonPath",
        StringValue(CreateDataDirFilename("p4src/egress_ports/egress_ports_v1model.json")));
    sw->SetAttribute("FlowTablePath", StringValue(""));
    sw->SetAttribute("EnableVoqFabric", BooleanValue(m_voq));
    switchNode->AddDevice(sw);

    Ptr<SwitchedEthernetChannel> channel = CreateObject<SwitchedEthernetChannel>();
    channel->SetAttribute("DataRate", DataRateValue(DataRate("10Gbps")));
    sw->Attach(channel);
    m_host0 = CreateObject<SwitchedEthernetHostDevice>();
    m_host0->SetAddress(Mac48Address("00:00:00:00:00:10"));
    node0->AddDevice(m_host0);
    m_host0->Attach(channel);

    Ptr<SimpleChannel> simple = CreateObject<SimpleChannel>();
    Ptr<LinkDownDevice> port = CreateObject<LinkDownDevice>();
    Ptr<SimpleNetDevice> host1 = CreateObject<SimpleNetDevice>();
    port->SetAddress(Mac48Address("00:00:00:00:00:20"));
    host1->SetAddress(Mac48Address("00:00:00:00:00:01"));
    port->SetChannel(simple);
    host1->SetChannel(simple);
    switchNode->AddDevice(port);
    node1->AddDevice(host1);
    sw->AddBridgePort(port);
    host1->SetReceiveCallback(MakeCallback(&BridgePortLinkDownTestCase::Receive, this));
    uint32_t dropped = 0;
    sw->TraceConnectWithoutContext("MacTxDrop", MakeBoundCallback(&CountFrame, &dropped));
    sw->Initialize();

    port->SetLinkUp(false);
    for (uint32_t k = 0; k < 3; k++)
    {
        Simulator::Schedule(MicroSeconds(1 + k), &BridgePortLinkDownTestCase::Send, this);
    }
    Simulator::Schedule(MicroSeconds(50), &LinkDownDevice::SetLinkUp, port, true);
    for (uint32_t k = 0; k < 3; k++)
    {
        Simulator::Schedule(MicroSeconds(100 + k), &BridgePortLinkDownTestCase::Send, this);
    }
    Simulator::Stop(MilliSeconds(10));
    Simulator::Run();

    NS_TEST_EXPECT_MSG_EQ(port->GetNFramesWhileDown(), 0, "Frames the device got while down");
    NS_TEST_EXPECT_MSG_EQ(dropped, 3, "Frames the switch dropped (MacTxDrop)");
    NS_TEST_EXPECT_MSG_EQ(m_received, 3, "Frames host 1 got after the link came up");
    if (m_voq)
    {
        // The traffic manager took account of all 6 frames
        auto core = dynamic_cast<P4CoreV1model*>(sw->GetCore());
        NS_TEST_ASSERT_MSG_EQ((core && core->GetTrafficManager()), true, "No traffic manager");
        const P4TrafficManager::TmStats& stats = core->GetTrafficManager()->GetStats();
        NS_TEST_EXPECT_MSG_EQ(stats.totalTransmitted, 3, "Frames the traffic manager sent");
        NS_TEST_EXPECT_MSG_EQ(stats.totalDropped, 3, "Frames the traffic manager dropped");
    }
}

/**
 * A CSMA bridge port whose device the channel has detached (on ns-3.49 its
 * link is then down, and CsmaNetDevice::SendFrom() asserts; ns-3.39 keeps the
 * link up and the device drops the frame, PhyTxDrop). Host 0 sends 3 frames to
 * host 1: none arrives, and each is dropped by the switch or by the device.
 */
class BridgePortCsmaDetachedTestCase : public TestCase
{
  public:
    BridgePortCsmaDetachedTestCase()
        : TestCase("v1model: a CSMA bridge port whose device is detached from its channel")
    {
    }

  private:
    void DoRun() override
    {
        SetDataDir(NS_TEST_SOURCEDIR);
        Ptr<Node> switchNode = CreateObject<Node>();
        Ptr<Node> node0 = CreateObject<Node>();
        Ptr<Node> node1 = CreateObject<Node>();

        Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
        sw->SetAttribute(
            "JsonPath",
            StringValue(CreateDataDirFilename("p4src/egress_ports/egress_ports_v1model.json")));
        sw->SetAttribute("FlowTablePath", StringValue(""));
        switchNode->AddDevice(sw);

        Ptr<SwitchedEthernetChannel> channel = CreateObject<SwitchedEthernetChannel>();
        channel->SetAttribute("DataRate", DataRateValue(DataRate("10Gbps")));
        sw->Attach(channel);
        Ptr<SwitchedEthernetHostDevice> host0 = CreateObject<SwitchedEthernetHostDevice>();
        host0->SetAddress(Mac48Address("00:00:00:00:00:10"));
        node0->AddDevice(host0);
        host0->Attach(channel);

        CsmaHelper csma;
        csma.SetChannelAttribute("DataRate", StringValue("100Mbps"));
        NetDeviceContainer devices = csma.Install(NodeContainer(switchNode, node1));
        Ptr<CsmaNetDevice> port = DynamicCast<CsmaNetDevice>(devices.Get(0));
        devices.Get(1)->SetAddress(Mac48Address("00:00:00:00:00:01"));
        sw->AddBridgePort(port);
        uint32_t received = 0;
        uint32_t switchDrops = 0;
        uint32_t deviceDrops = 0;
        devices.Get(1)->TraceConnectWithoutContext("MacRx",
                                                   MakeBoundCallback(&CountFrame, &received));
        sw->TraceConnectWithoutContext("MacTxDrop", MakeBoundCallback(&CountFrame, &switchDrops));
        port->TraceConnectWithoutContext("PhyTxDrop", MakeBoundCallback(&CountFrame, &deviceDrops));
        sw->Initialize();
        DynamicCast<CsmaChannel>(port->GetChannel())->Detach(port);

        for (uint32_t k = 0; k < 3; k++)
        {
            Simulator::Schedule(MicroSeconds(1 + k), [host0]() {
                host0->Send(Create<Packet>(PAYLOAD), Mac48Address("00:00:00:00:00:01"), 0x88b5);
            });
        }
        Simulator::Stop(MilliSeconds(10));
        Simulator::Run();

        NS_TEST_EXPECT_MSG_EQ(received, 0, "Frames host 1 got over the detached link");
        NS_TEST_EXPECT_MSG_EQ(switchDrops + deviceDrops, 3, "Frames dropped");
        if (!port->IsLinkUp())
        {
            NS_TEST_EXPECT_MSG_EQ(switchDrops, 3, "Frames the switch dropped (link down)");
        }
    }

    void DoTeardown() override
    {
        Simulator::Destroy();
    }
};

/**
 * A bridge port whose device does not report the end of a transmission
 * (SimpleNetDevice has no PhyTxEnd trace). Host 0 sends 5 frames, 1 us apart,
 * to the host behind such a port, and all 5 must arrive. Without a data rate,
 * the port is free again at once. With one, it is free again one transmission
 * time after each frame, so the switch sends the frames that far apart. Then
 * host 1 sends a frame: the switch must receive it on that port too. The same
 * holds for a device with a PhyTxDrop trace but no PhyTxEnd.
 */
class BridgePortNoTxEndTestCase : public TestCase
{
  public:
    /// \param dropTrace the port's device has a PhyTxDrop trace (DropTraceDevice)
    explicit BridgePortNoTxEndTestCase(DataRate rate, bool voq = false, bool dropTrace = false)
        : TestCase(Name(rate, voq, dropTrace)),
          m_rate(rate),
          m_voq(voq),
          m_dropTrace(dropTrace)
    {
    }

  private:
    /// The name of the test case
    static std::string Name(DataRate rate, bool voq, bool dropTrace)
    {
        return std::string(voq ? "v1model, VOQ fabric: " : "v1model: ") +
               (dropTrace ? "a bridge port with PhyTxDrop but no PhyTxEnd"
                          : "a bridge port without PhyTxEnd") +
               (rate.GetBitRate() == 0 ? " sends every frame" : " sends at its data rate");
    }

    void DoRun() override;

    void DoTeardown() override
    {
        Simulator::Destroy();
    }

    /// Counts a frame that host 1 receives
    bool Receive(Ptr<NetDevice>, Ptr<const Packet>, uint16_t, const Address&)
    {
        m_received++;
        return true;
    }

    /// Host 0 sends one frame to host 1
    void Send()
    {
        m_host0->Send(Create<Packet>(PAYLOAD), Mac48Address("00:00:00:00:00:01"), 0x88b5);
    }

    /// Records when the switch sends a frame
    void SwitchTx(Ptr<const Packet>)
    {
        m_switchTx.push_back(Simulator::Now());
    }

    /// Counts a frame that the switch receives
    void SwitchRx(Ptr<const Packet>)
    {
        m_switchRx++;
    }

    DataRate m_rate; ///< "DataRate" of the SimpleNetDevice port, 0 = none
    Ptr<SwitchedEthernetHostDevice> m_host0;
    bool m_voq;       ///< EnableVoqFabric
    bool m_dropTrace; ///< the port is a DropTraceDevice
    uint32_t m_received{0};
    std::vector<Time> m_switchTx; ///< when the switch sent each frame
    uint32_t m_switchRx{0};       ///< frames the switch received
};

void
BridgePortNoTxEndTestCase::DoRun()
{
    SetDataDir(NS_TEST_SOURCEDIR);
    Ptr<Node> switchNode = CreateObject<Node>();
    Ptr<Node> node0 = CreateObject<Node>();
    Ptr<Node> node1 = CreateObject<Node>();

    Ptr<P4SwitchNetDevice> sw = CreateObject<P4SwitchNetDevice>();
    sw->SetAttribute("JsonPath",
                     StringValue(CreateDataDirFilename(
                         "p4src/egress_ports/egress_ports_v1model.json")));
    sw->SetAttribute("FlowTablePath", StringValue(""));
    sw->SetAttribute("EnableVoqFabric", BooleanValue(m_voq));
    switchNode->AddDevice(sw);

    // 10 Gbps: host 0 sends a frame in 0.81 us, before its next one is due
    Ptr<SwitchedEthernetChannel> channel = CreateObject<SwitchedEthernetChannel>();
    channel->SetAttribute("DataRate", DataRateValue(DataRate("10Gbps")));
    sw->Attach(channel);
    m_host0 = CreateObject<SwitchedEthernetHostDevice>();
    m_host0->SetAddress(Mac48Address("00:00:00:00:00:10"));
    node0->AddDevice(m_host0);
    m_host0->Attach(channel);

    Ptr<SimpleChannel> simple = CreateObject<SimpleChannel>();
    Ptr<SimpleNetDevice> port;
    if (m_dropTrace)
    {
        port = CreateObject<DropTraceDevice>();
    }
    else
    {
        port = CreateObject<SimpleNetDevice>();
    }
    Ptr<SimpleNetDevice> host1 = CreateObject<SimpleNetDevice>();
    port->SetAddress(Mac48Address("00:00:00:00:00:20"));
    host1->SetAddress(Mac48Address("00:00:00:00:00:01"));
    port->SetAttribute("DataRate", DataRateValue(m_rate));
    port->SetChannel(simple);
    host1->SetChannel(simple);
    switchNode->AddDevice(port);
    node1->AddDevice(host1);
    sw->AddBridgePort(port);
    host1->SetReceiveCallback(MakeCallback(&BridgePortNoTxEndTestCase::Receive, this));
    sw->TraceConnectWithoutContext("MacTx",
                                   MakeCallback(&BridgePortNoTxEndTestCase::SwitchTx, this));
    sw->TraceConnectWithoutContext("MacRx",
                                   MakeCallback(&BridgePortNoTxEndTestCase::SwitchRx, this));
    sw->Initialize();

    for (uint32_t k = 0; k < 5; k++)
    {
        Simulator::Schedule(MicroSeconds(1 + k), &BridgePortNoTxEndTestCase::Send, this);
    }
    // Host 1 sends a frame through the port (the program drops it)
    Simulator::Schedule(MicroSeconds(100), [host1]() {
        host1->Send(Create<Packet>(PAYLOAD), Mac48Address("00:00:00:00:00:10"), 0x88b5);
    });
    Simulator::Stop(MilliSeconds(10));
    Simulator::Run();

    NS_TEST_EXPECT_MSG_EQ(m_received, 5, "Frames for the SimpleNetDevice port were lost");
    NS_TEST_EXPECT_MSG_EQ(m_switchTx.size(), 5, "The switch did not send 5 frames");
    NS_TEST_EXPECT_MSG_EQ(m_switchRx, 6, "The switch did not receive host 1's frame");
    if (m_rate.GetBitRate() > 0)
    {
        // The SimpleNetDevice sends the payload without a header
        Time txTime = m_rate.CalculateBytesTxTime(PAYLOAD);
        for (size_t k = 1; k < m_switchTx.size(); k++)
        {
            NS_TEST_EXPECT_MSG_EQ(m_switchTx[k] - m_switchTx[k - 1],
                                  txTime,
                                  "Frame " << k << " not one transmission time after the last");
        }
    }
    if (m_voq)
    {
        // The frames went through the VOQ fabric's traffic manager
        auto core = dynamic_cast<P4CoreV1model*>(sw->GetCore());
        NS_TEST_ASSERT_MSG_EQ((core && core->GetTrafficManager()), true, "No traffic manager");
        const P4TrafficManager::TmStats& stats = core->GetTrafficManager()->GetStats();
        NS_TEST_EXPECT_MSG_EQ(stats.totalTransmitted, 5, "Frames the traffic manager sent");
        NS_TEST_EXPECT_MSG_EQ(stats.totalDropped, 0, "Frames the traffic manager dropped");
    }
}

/**
 * \ingroup p4sim-tests
 * Devices that cannot be bridge ports, as CheckBridgePort() reports them
 * (AddBridgePort() ends the simulation with its message): a
 * SwitchedEthernetHostDevice passes up only the frames for its own address,
 * so the message points to Attach(); ns-3's PointToPointNetDevice has no
 * SendFrom(). CSMA, P4 point-to-point and SimpleNetDevice ports pass.
 */
class BridgePortRefusedTestCase : public TestCase
{
  public:
    BridgePortRefusedTestCase()
        : TestCase("Devices that cannot be bridge ports are refused, with what to use instead")
    {
    }

  private:
    void DoRun() override
    {
        Ptr<SwitchedEthernetHostDevice> host = CreateObject<SwitchedEthernetHostDevice>();
        host->SetAddress(Mac48Address::Allocate());
        std::string message = P4SwitchNetDevice::CheckBridgePort(host);
        NS_TEST_EXPECT_MSG_NE(message.find("SwitchedEthernetHostDevice cannot be a bridge port"),
                              std::string::npos,
                              "Unexpected message: " << message);
        NS_TEST_EXPECT_MSG_NE(message.find("P4SwitchNetDevice::Attach()"),
                              std::string::npos,
                              "Unexpected message: " << message);

        Ptr<PointToPointNetDevice> p2p = CreateObject<PointToPointNetDevice>();
        p2p->SetAddress(Mac48Address::Allocate());
        message = P4SwitchNetDevice::CheckBridgePort(p2p);
        NS_TEST_EXPECT_MSG_NE(message.find("does not support SendFrom"),
                              std::string::npos,
                              "Unexpected message: " << message);

        Ptr<Node> a = CreateObject<Node>();
        Ptr<Node> b = CreateObject<Node>();
        CsmaHelper csma;
        P4PointToPointHelper p4p2p;
        Ptr<SimpleNetDevice> simple = CreateObject<SimpleNetDevice>();
        simple->SetAddress(Mac48Address::Allocate());
        std::vector<Ptr<NetDevice>> ports = {csma.Install(NodeContainer(a, b)).Get(0),
                                             p4p2p.Install(a, b).Get(0),
                                             simple};
        for (const Ptr<NetDevice>& port : ports)
        {
            NS_TEST_EXPECT_MSG_EQ(P4SwitchNetDevice::CheckBridgePort(port),
                                  "",
                                  port->GetInstanceTypeId().GetName() << " was refused");
        }
    }

    void DoTeardown() override
    {
        Simulator::Destroy();
    }
};

static class P4BridgePortTestSuite : public TestSuite
{
  public:
    P4BridgePortTestSuite()
        : TestSuite("p4-bridge-port", TestSuite::Type::UNIT)
    {
        AddTestCase(new BridgePortTestCase("v1model", P4SWITCH_ARCH_V1MODEL), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortTestCase("psa", P4SWITCH_ARCH_PSA), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortTestCase("v1model", P4SWITCH_ARCH_V1MODEL, true),
                    P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortNoTxEndTestCase(DataRate(0)), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortNoTxEndTestCase(DataRate("100Mbps")), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortNoTxEndTestCase(DataRate(0), true), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortNoTxEndTestCase(DataRate("100Mbps"), true), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortNoTxEndTestCase(DataRate("100Mbps"), false, true),
                    P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortNoTxEndTestCase(DataRate("100Mbps"), true, true),
                    P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortSyncDropTestCase(false), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortSyncDropTestCase(true), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortLinkDownTestCase(false), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortLinkDownTestCase(true), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortCsmaDetachedTestCase(), P4SIM_TEST_QUICK);
        AddTestCase(new BridgePortRefusedTestCase(), P4SIM_TEST_QUICK);
    }
} g_p4BridgePortTestSuite;
