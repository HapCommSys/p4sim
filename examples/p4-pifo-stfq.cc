/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * Weighted fair queueing with a PIFO: the P4 program computes a rank for each
 * packet, and the switch sends the packet with the smallest rank first
 * (QueueScheduler ns3::P4PifoScheduler).
 *
 *   host0 (10.1.1.1, weight 1) ──1 Gbps──┐
 *   host1 (10.1.1.2, weight 1) ──1 Gbps──┼── P4 switch ──100 Mbps──> host3 (10.1.1.4)
 *   host2 (10.1.1.3, weight 2) ──1 Gbps──┘
 *
 * Each of hosts 0 to 2 sends a UDP flow of 60 Mbps to host 3 with random times
 * between the packets (Poisson arrivals): 180 Mbps into a port of 100 Mbps.
 * The P4 program (stfq.p4) implements start-time fair queueing (STFQ): the rank
 * of a packet is its start time in virtual time, and a flow of twice the weight
 * advances its start times half as fast per byte. The weights 1:1:2 are in the
 * flow table (as costs per byte, 2:2:1), so the flows get 25 %, 25 % and 50 % of
 * the port. The program drops the packets of a flow that runs too far ahead of
 * the virtual time (the flow's buffer).
 *
 * With --scheduler=strict the switch serves its usual priority queues, all
 * packets in queue 0, and the example empties the weight table, so the program
 * computes no ranks: the port's FIFO shares the link by the arrival rates, about
 * a third each.
 */

#include "example-check.h"

#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/format-utils.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"
#include "ns3/p4-core-v1model.h"
#include "ns3/p4-helper.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/switched-ethernet-helper.h"

#include <cmath>
#include <iomanip>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("P4PifoStfq");

namespace
{

/// A flow and what reached the receiver
struct Flow
{
    uint32_t weight;      ///< its weight in the flow table
    uint32_t sent{0};     ///< packets sent
    uint64_t rxBytes{0};  ///< bytes received in the measurement window
    uint32_t received{0}; ///< packets received, in all
};

/// Sends UDP packets of 1000 bytes with random times between them (Poisson arrivals)
class PoissonSource : public Application
{
  public:
    PoissonSource(const Address& to, DataRate rate, int64_t stream, Flow* flow)
        : m_to(to),
          m_meanInterval(rate.CalculateBytesTxTime(PACKET_SIZE)),
          m_flow(flow),
          m_interval(CreateObject<ExponentialRandomVariable>())
    {
        m_interval->SetStream(stream);
    }

  private:
    static constexpr uint32_t PACKET_SIZE = 1000; ///< bytes, UDP payload

    void StartApplication() override
    {
        m_socket = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
        m_socket->Connect(m_to);
        ScheduleNext();
    }

    void StopApplication() override
    {
        m_next.Cancel();
        m_socket->Close();
    }

    void ScheduleNext()
    {
        Time wait = Seconds(m_interval->GetValue(m_meanInterval.GetSeconds(), 0));
        m_next = Simulator::Schedule(wait, &PoissonSource::Send, this);
    }

    void Send()
    {
        m_socket->Send(Create<Packet>(PACKET_SIZE));
        m_flow->sent++;
        ScheduleNext();
    }

    Address m_to;                              ///< destination
    Time m_meanInterval;                       ///< mean time between two packets
    Flow* m_flow;                              ///< counts the packets
    Ptr<ExponentialRandomVariable> m_interval; ///< time between two packets
    Ptr<Socket> m_socket;                      ///< UDP socket
    EventId m_next;                            ///< the next packet
};

/// The measurement window: after the start, until the senders stop
Time g_measureFrom;
Time g_measureTo;

void
Received(Flow* flow, Ptr<const Packet> packet, const Address&)
{
    flow->received++;
    if (Simulator::Now() >= g_measureFrom && Simulator::Now() <= g_measureTo)
    {
        flow->rxBytes += packet->GetSize();
    }
}

/// Fills the ARP caches of the hosts with each other's addresses: the P4
/// program forwards IPv4 only, so ARP requests would go nowhere
void
FillArpCaches(const Ipv4InterfaceContainer& interfaces)
{
    for (uint32_t i = 0; i < interfaces.GetN(); i++)
    {
        auto [ipv4, ifIndex] = interfaces.Get(i);
        Ptr<ArpCache> cache =
            DynamicCast<Ipv4L3Protocol>(ipv4)->GetInterface(ifIndex)->GetArpCache();
        for (uint32_t j = 0; j < interfaces.GetN(); j++)
        {
            if (i != j)
            {
                ArpCache::Entry* entry = cache->Add(interfaces.GetAddress(j));
                entry->SetMacAddress(
                    interfaces.Get(j).first->GetNetDevice(interfaces.Get(j).second)->GetAddress());
                entry->MarkPermanent();
            }
        }
    }
}

/// Entry \p index of register \p name of the switch
uint64_t
Register(Ptr<P4SwitchNetDevice> sw, const std::string& name, size_t index)
{
    bm::Data value;
    sw->GetCore()->register_read(0, name, index, &value);
    return value.get<uint64_t>();
}

} // namespace

int
main(int argc, char* argv[])
{
    std::string scheduler = "pifo";
    std::string rate = "60Mbps";
    double seconds = 2.0;
    CommandLine cmd;
    cmd.AddValue("scheduler",
                 "pifo: STFQ ranks in one PIFO per port; strict: priority queues, one FIFO",
                 scheduler);
    cmd.AddValue("rate", "Data rate of each flow", rate);
    cmd.AddValue("seconds", "How long the flows send", seconds);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(scheduler != "pifo" && scheduler != "strict",
                    "--scheduler must be pifo or strict");
    bool pifo = scheduler == "pifo";

    std::string p4Dir = GetP4ExamplePath() + "/stfq";
    NodeContainer hosts;
    hosts.Create(4);
    Ptr<Node> switchNode = CreateObject<Node>();

    P4Helper p4;
    p4.SetDeviceAttribute("JsonPath", StringValue(p4Dir + "/stfq.json"));
    p4.SetDeviceAttribute("FlowTablePath", StringValue(p4Dir + "/flowtable_0.txt"));
    p4.SetDeviceAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_V1MODEL));
    p4.SetDeviceAttribute(
        "QueueScheduler",
        StringValue(pifo ? "ns3::P4PifoScheduler" : "ns3::P4StrictPriorityScheduler"));
    Ptr<P4SwitchNetDevice> sw = DynamicCast<P4SwitchNetDevice>(p4.Install(switchNode).Get(0));

    SwitchedEthernetHelper eth;
    eth.SetChannelAttribute("DataRate", StringValue("1Gbps"));
    eth.SetChannelAttribute("Delay", StringValue("1us"));
    NetDeviceContainer devices = eth.Install(sw, hosts);
    // The link to host 3 is the bottleneck
    sw->GetPortChannel(3)->SetAttribute("DataRate", DataRateValue(DataRate("100Mbps")));

    InternetStackHelper internet;
    internet.Install(hosts);
    Ipv4AddressHelper ipv4;
    ipv4.SetBase("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer interfaces = ipv4.Assign(devices);
    FillArpCaches(interfaces);

    // The switch loads its flow table now; without PIFOs, the ranks mean nothing
    sw->Initialize();
    if (!pifo)
    {
        sw->GetCore()->mt_clear_entries(0, "MyIngress.flow_weight", false);
    }

    const Time start = Seconds(0.1);
    g_measureFrom = start + Seconds(0.2); // after the queue has filled
    g_measureTo = start + Seconds(seconds);
    Flow flows[3] = {{1}, {1}, {2}};
    for (uint32_t f = 0; f < 3; f++)
    {
        uint16_t port = 5000 + f;
        PacketSinkHelper sink("ns3::UdpSocketFactory",
                              InetSocketAddress(Ipv4Address::GetAny(), port));
        ApplicationContainer sinkApp = sink.Install(hosts.Get(3));
        sinkApp.Get(0)->TraceConnectWithoutContext("Rx", MakeBoundCallback(&Received, &flows[f]));

        Ptr<PoissonSource> source =
            CreateObject<PoissonSource>(InetSocketAddress(interfaces.GetAddress(3), port),
                                        DataRate(rate),
                                        f,
                                        &flows[f]);
        hosts.Get(f)->AddApplication(source);
        source->SetStartTime(start);
        source->SetStopTime(start + Seconds(seconds));
    }

    Simulator::Stop(start + Seconds(seconds + 1));
    Simulator::Run();

    uint64_t total = 0;
    uint32_t weights = 0;
    for (const Flow& f : flows)
    {
        total += f.rxBytes;
        weights += f.weight;
    }
    double window = (g_measureTo - g_measureFrom).GetSeconds();
    std::cout << (pifo ? "STFQ ranks in a PIFO per port"
                       : "Strict priority, all packets in queue 0")
              << ": three flows of " << rate << " into 100 Mbps\n\n"
              << "flow  weight     sent  received   goodput (Mbps)   share   expected"
              << (pifo ? "   dropped ahead" : "") << "\n";
    int failed = 0;
    for (uint32_t f = 0; f < 3; f++)
    {
        const Flow& flow = flows[f];
        double share = total ? double(flow.rxBytes) / total : 0;
        double expected = pifo ? double(flow.weight) / weights : 1.0 / 3;
        std::cout << std::setw(4) << f << std::setw(8) << flow.weight << std::setw(9) << flow.sent
                  << std::setw(10) << flow.received << std::fixed << std::setprecision(1)
                  << std::setw(17) << flow.rxBytes * 8 / window / 1e6 << std::setw(7) << share * 100
                  << " %" << std::setw(8) << expected * 100 << " %";
        if (pifo)
        {
            std::cout << std::setw(18) << Register(sw, "ahead_drops", f);
            failed |= std::abs(share - expected) > 0.05 * expected;
        }
        std::cout << "\n";
    }
    if (pifo)
    {
        std::cout << "\nThe PIFO dropped " << sw->GetV1ModelCore()->GetQueueScheduler()->GetDrops()
                  << " packets; virtual time at the end: " << Register(sw, "virtual_time", 0)
                  << "\n";
    }
    Simulator::Destroy();
    if (!pifo)
    {
        return 0; // a FIFO: the shares follow the arrival rates
    }
    return p4sim_example::Check(!failed, "the flows got the shares of their weights, within 5 %");
}
