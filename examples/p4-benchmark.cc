/*
 * Copyright (c) 2026 TU Dresden
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Authors: Mingyu Ma <mingyu.ma@tu-dresden.de>
 */

/**
 * Benchmark: how fast P4sim forwards packets, and how it scales
 * (doc/performance.md; utils/benchmark.py runs the measurements).
 *
 * --topo=single: one switch (simple_v1model, IPv4 forwarding) with --hosts hosts;
 *   host i sends to host i + hosts/2.
 * --topo=fattree: a k-ary fat tree (--k, even): 5k²/4 switches (fat-tree/switch.json),
 *   k³/4 hosts; host i sends to host hosts-1-i. Flow tables are generated into
 *   p4-benchmark-files/ in the working directory.
 *
 * --ports selects the links of the switches:
 *   eth     switched-Ethernet ports (SwitchedEthernetChannel), the default of P4sim 2.0
 *   bridge  bridge ports over CSMA links (P4Helper::Install(node, devices))
 *   ns3     single topology only: ns-3's BridgeNetDevice over CSMA, without P4 (baseline)
 *
 * Each sender sends --packets UDP packets in Ethernet frames of --frameSize bytes (FCS
 * included) at --load times the Ethernet packet rate of the link (preamble and
 * interframe gap included): 1.0 saturates the sender's link. One packet per flow
 * before the traffic resolves ARP. The program prints the wall-clock time of each
 * phase, the packets per wall-clock second, the ratio of simulated to wall-clock time
 * and the memory, and a line "RESULT key=value ..." for scripts. It exits with 1
 * unless the receivers got the share MinDelivery (default 0.99) of the packets.
 *
 *   ./ns3 run "p4-benchmark --frameSize=64 --packets=200000"
 *   ./ns3 run "p4-benchmark --topo=fattree --k=8 --ports=bridge --load=0.1"
 */

#include "example-check.h"

#include "ns3/applications-module.h"
#include "ns3/bridge-helper.h"
#include "ns3/build-flowtable-helper.h"
#include "ns3/core-module.h"
#include "ns3/csma-helper.h"
#include "ns3/fattree-topo-helper.h"
#include "ns3/format-utils.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"
#include "ns3/p4-helper.h"
#include "ns3/p4-net-builder.h"
#include "ns3/p4-switch-net-device.h"
#include "ns3/p4-topology-reader-helper.h"
#include "ns3/switched-ethernet-channel.h"
#include "ns3/switched-ethernet-helper.h"

#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sys/resource.h>

using namespace ns3;

namespace
{

using Clock = std::chrono::steady_clock;

const uint16_t PORT = 9;                       ///< UDP port of the receivers
const uint32_t HEADER_BYTES = 14 + 4 + 20 + 8; ///< Ethernet header and FCS, IPv4, UDP

/// \return the seconds since \p t
double
Since(Clock::time_point t)
{
    return std::chrono::duration<double>(Clock::now() - t).count();
}

/// \return a field of /proc/self/status in MB (VmRSS: resident now, VmHWM: peak); 0 if unknown
double
MemoryMb(const std::string& field)
{
    std::ifstream status("/proc/self/status");
    for (std::string line; std::getline(status, line);)
    {
        if (line.rfind(field + ":", 0) == 0)
        {
            return std::stod(line.substr(field.size() + 1)) / 1024; // in kB
        }
    }
    return 0;
}

/// \return the CPU time of this process (user and system) in seconds
double
CpuSeconds()
{
    rusage usage{};
    getrusage(RUSAGE_SELF, &usage);
    return usage.ru_utime.tv_sec + usage.ru_stime.tv_sec +
           (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
}

uint64_t g_switchFrames = 0;      ///< frames sent by the switches
Clock::time_point g_trafficStart; ///< wall clock when the traffic starts
double g_cpuAtStart = 0;          ///< CPU time when the traffic starts
uint64_t g_eventsAtStart = 0;     ///< events executed when the traffic starts
double g_rssAtStart = 0;          ///< resident memory when the traffic starts (MB)

void
CountFrame(Ptr<const Packet>)
{
    g_switchFrames++;
}

void
TrafficStarts()
{
    g_trafficStart = Clock::now();
    g_cpuAtStart = CpuSeconds();
    g_eventsAtStart = Simulator::GetEventCount();
    g_rssAtStart = MemoryMb("VmRSS");
    g_switchFrames = 0;
}

/// A sender and its receiver (host indices)
struct Flow
{
    uint32_t from;
    uint32_t to;
};

} // namespace

int
main(int argc, char* argv[])
{
    std::string topo = "single";
    std::string ports = "eth";
    uint32_t nHosts = 2;
    uint32_t k = 4;
    uint32_t frameSize = 64;
    uint32_t packets = 10000;
    double load = 1.0;
    std::string linkRate = "10Gbps";
    // CSMA, half duplex, holds the channel while a frame propagates: with 1 us, the
    // hosts' CSMA links lose packets even at half the packet rate
    std::string linkDelay = "10ns";

    CommandLine cmd(__FILE__);
    cmd.AddValue("topo", "single (one switch) or fattree", topo);
    cmd.AddValue("ports", "eth (switched-Ethernet), bridge (CSMA) or ns3 (no P4)", ports);
    cmd.AddValue("hosts", "single: number of hosts, even", nHosts);
    cmd.AddValue("k", "fattree: pods, even", k);
    cmd.AddValue("frameSize", "Ethernet frame with FCS, 64 to 1518 bytes", frameSize);
    cmd.AddValue("packets", "Packets per flow", packets);
    cmd.AddValue("load", "Offered load per flow, share of the Ethernet packet rate", load);
    cmd.AddValue("linkRate", "Data rate of every link", linkRate);
    cmd.AddValue("linkDelay", "Propagation delay of every link", linkDelay);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(topo != "single" && topo != "fattree", "--topo must be single or fattree");
    NS_ABORT_MSG_IF(ports != "eth" && ports != "bridge" && ports != "ns3",
                    "--ports must be eth, bridge or ns3");
    NS_ABORT_MSG_IF(topo == "fattree" && ports == "ns3", "--ports=ns3 needs --topo=single");
    NS_ABORT_MSG_IF(topo == "single" && (nHosts < 2 || nHosts % 2), "--hosts must be even");
    NS_ABORT_MSG_IF(topo == "fattree" && (k < 2 || k % 2), "--k must be even");
    NS_ABORT_MSG_IF(frameSize < 64 || frameSize > 1518, "--frameSize must be 64 to 1518");
    NS_ABORT_MSG_IF(load <= 0 || load > 1, "--load must be above 0 and at most 1");

    // ARP requests leave at once, and the packets that wait for a reply are kept
    Config::SetDefault("ns3::ArpL3Protocol::RequestJitter",
                       StringValue("ns3::ConstantRandomVariable[Constant=0]"));
    Config::SetDefault("ns3::ArpCache::PendingQueueSize", UintegerValue(100));

    Clock::time_point buildStart = Clock::now();
    NodeContainer hosts;
    NodeContainer switches;
    std::vector<NetDeviceContainer> hostDevs;
    std::vector<Flow> flows;
    P4Helper p4;
    p4.SetDeviceAttribute("P4SwitchArch", UintegerValue(P4SWITCH_ARCH_V1MODEL));
    SwitchedEthernetHelper eth;
    eth.SetChannelAttribute("DataRate", StringValue(linkRate));
    eth.SetChannelAttribute("Delay", StringValue(linkDelay));
    eth.SetChannelAttribute("Framing", StringValue("Ethernet"));
    CsmaHelper csma;
    csma.SetChannelAttribute("DataRate", StringValue(linkRate));
    csma.SetChannelAttribute("Delay", StringValue(linkDelay));
    InternetStackHelper internet;
    Ipv4AddressHelper ipv4("10.0.0.0", "255.255.0.0");
    std::vector<Ipv4InterfaceContainer> ip;
    std::string dir = "p4-benchmark-files/";
    std::filesystem::create_directories(dir);

    if (topo == "single")
    {
        // host i on port i; the flow table maps the address of host i to port i
        hosts.Create(nHosts);
        switches.Create(1);
        internet.Install(hosts);
        p4.SetDeviceAttribute(
            "JsonPath",
            StringValue(GetP4ExamplePath() + "/simple_v1model/simple_v1model.json"));
        p4.SetDeviceAttribute("FlowTablePath", StringValue(dir + "flowtable_single.txt"));
        Ptr<P4SwitchNetDevice> sw;
        if (ports == "eth")
        {
            sw = DynamicCast<P4SwitchNetDevice>(p4.Install(switches.Get(0)).Get(0));
        }
        NetDeviceContainer switchPorts;
        for (uint32_t i = 0; i < nHosts; i++)
        {
            if (ports == "eth")
            {
                hostDevs.push_back(eth.ConnectHost(sw, hosts.Get(i)));
            }
            else
            {
                NetDeviceContainer link =
                    csma.Install(NodeContainer(switches.Get(0), hosts.Get(i)));
                switchPorts.Add(link.Get(0));
                hostDevs.emplace_back(link.Get(1));
            }
            ip.push_back(ipv4.Assign(hostDevs[i]));
        }
        if (ports == "bridge")
        {
            p4.Install(switches.Get(0), switchPorts);
        }
        else if (ports == "ns3")
        {
            BridgeHelper().Install(switches.Get(0), switchPorts);
        }
        std::ofstream table(dir + "flowtable_single.txt");
        table << "table_set_default ipv4_nhop drop\ntable_set_default arp_simple drop\n";
        for (uint32_t i = 0; i < nHosts; i++)
        {
            table << "table_add ipv4_nhop ipv4_forward " << Uint32IpToHex(ip[i].GetAddress(0).Get())
                  << " => " << Mac48Address::ConvertFrom(hostDevs[i].Get(0)->GetAddress()) << " "
                  << i << "\n"
                  << "table_add arp_simple set_arp_nhop "
                  << Uint32IpToHex(ip[i].GetAddress(0).Get()) << " => " << i << "\n";
        }
        for (uint32_t i = 0; i < nHosts / 2; i++)
        {
            flows.push_back({i, i + nHosts / 2});
        }
    }
    else
    {
        // The fat tree of p4-topo-fattree, from a topology file
        FattreeTopoHelper fattree(k, dir + "topo.txt");
        fattree.Write();
        P4TopologyReaderHelper readerHelper;
        readerHelper.SetFileName(dir + "topo.txt");
        readerHelper.SetFileType("CsmaTopo");
        Ptr<P4TopologyReader> reader = readerHelper.GetTopologyReader();
        NS_ABORT_MSG_IF(reader->LinksSize() == 0, "cannot read " << dir << "topo.txt");
        hosts = reader->GetHostNodeContainer();
        switches = reader->GetSwitchNodeContainer();
        internet.Install(hosts);
        const uint32_t nSwitches = switches.GetN();
        nHosts = hosts.GetN();
        std::vector<SwitchNodeC_t> switchNodes(nSwitches);
        std::vector<HostNodeC_t> hostNodes(nHosts);
        p4.SetDeviceAttribute("JsonPath",
                              StringValue(GetP4ExamplePath() + "/fat-tree/switch.json"));
        if (ports == "bridge")
        {
            BuildNetworkFromTopology(reader, csma, switchNodes, hostNodes);
            for (uint32_t s = 0; s < nSwitches; s++)
            {
                p4.SetDeviceAttribute("FlowTablePath",
                                      StringValue(dir + "flowtable_" + std::to_string(s)));
                p4.Install(switches.Get(s), switchNodes[s].switchDevices);
            }
        }
        else
        {
            // As BuildNetworkFromTopology(), with a SwitchedEthernetChannel per link
            std::vector<Ptr<P4SwitchNetDevice>> sw;
            for (uint32_t s = 0; s < nSwitches; s++)
            {
                p4.SetDeviceAttribute("FlowTablePath",
                                      StringValue(dir + "flowtable_" + std::to_string(s)));
                sw.push_back(DynamicCast<P4SwitchNetDevice>(p4.Install(switches.Get(s)).Get(0)));
            }
            for (auto link = reader->LinksBegin(); link != reader->LinksEnd(); ++link)
            {
                uint32_t from = link->GetFromIndex();
                uint32_t to = link->GetToIndex();
                if (link->GetFromType() == 's' && link->GetToType() == 's')
                {
                    Ptr<SwitchedEthernetChannel> channel = CreateObject<SwitchedEthernetChannel>();
                    channel->SetAttribute("DataRate", StringValue(linkRate));
                    channel->SetAttribute("Delay", StringValue(linkDelay));
                    channel->SetAttribute("Framing", StringValue("Ethernet"));
                    switchNodes[from].switchPortInfos.push_back(
                        "s" + std::to_string(to) + "_" + std::to_string(sw[to]->GetNPorts()));
                    switchNodes[to].switchPortInfos.push_back(
                        "s" + std::to_string(from) + "_" + std::to_string(sw[from]->GetNPorts()));
                    sw[from]->Attach(channel);
                    sw[to]->Attach(channel);
                }
                else
                {
                    uint32_t s = link->GetFromType() == 's' ? from : to;
                    uint32_t h = (link->GetFromType() == 's' ? to : from) - nSwitches;
                    hostNodes[h].linkSwitchIndex = s;
                    hostNodes[h].linkSwitchPort = sw[s]->GetNPorts();
                    switchNodes[s].switchPortInfos.push_back("h" + std::to_string(h));
                    hostNodes[h].hostDevice = eth.ConnectHost(sw[s], hosts.Get(h));
                }
            }
        }
        std::vector<unsigned int> linkSwitchIndex;
        std::vector<unsigned int> linkSwitchPort;
        std::vector<std::string> hostIpv4;
        std::vector<std::vector<std::string>> switchPortInfo;
        for (uint32_t h = 0; h < nHosts; h++)
        {
            hostDevs.push_back(hostNodes[h].hostDevice);
            ip.push_back(ipv4.Assign(hostDevs[h]));
            linkSwitchIndex.push_back(hostNodes[h].linkSwitchIndex);
            linkSwitchPort.push_back(hostNodes[h].linkSwitchPort);
            hostIpv4.push_back(Uint32IpToHex(ip[h].GetAddress(0).Get()));
        }
        for (uint32_t s = 0; s < nSwitches; s++)
        {
            switchPortInfo.push_back(switchNodes[s].switchPortInfos);
        }
        BuildFlowtableHelper flowTables("fattree", k);
        flowTables.Build(linkSwitchIndex, linkSwitchPort, hostIpv4, switchPortInfo);
        flowTables.Write(dir);
        for (uint32_t i = 0; i < nHosts / 2; i++)
        {
            flows.push_back({i, nHosts - 1 - i});
        }
    }

    // Traffic: one packet per flow at 0.5 s for ARP, then the measured packets from 1 s
    const uint32_t payload = frameSize - HEADER_BYTES;
    const double wireBits = (frameSize + 20) * 8.0; // preamble, SFD and interframe gap
    const Time interval =
        NanoSeconds(std::ceil(wireBits / DataRate(linkRate).GetBitRate() / load * 1e9));
    const Time trafficStart = Seconds(1);
    const Time trafficTime = interval * packets;
    std::vector<Ptr<UdpServer>> servers;
    for (const Flow& flow : flows)
    {
        servers.push_back(
            DynamicCast<UdpServer>(UdpServerHelper(PORT).Install(hosts.Get(flow.to)).Get(0)));
        Address to = ip[flow.to].GetAddress(0);
        UdpClientHelper arp(to, PORT);
        arp.SetAttribute("MaxPackets", UintegerValue(1));
        arp.SetAttribute("PacketSize", UintegerValue(payload));
        arp.Install(hosts.Get(flow.from)).Start(Seconds(0.5));
        UdpClientHelper client(to, PORT);
        client.SetAttribute("MaxPackets", UintegerValue(packets));
        client.SetAttribute("Interval", TimeValue(interval));
        client.SetAttribute("PacketSize", UintegerValue(payload));
        client.Install(hosts.Get(flow.from)).Start(trafficStart);
    }
    if (ports == "ns3")
    {
        for (uint32_t i = 0; i < switches.Get(0)->GetNDevices(); i++)
        {
            switches.Get(0)->GetDevice(i)->TraceConnectWithoutContext("MacTx",
                                                                      MakeCallback(&CountFrame));
        }
    }
    else
    {
        Config::ConnectWithoutContext("/NodeList/*/DeviceList/*/$ns3::P4SwitchNetDevice/MacTx",
                                      MakeCallback(&CountFrame));
    }
    Simulator::Schedule(trafficStart, &TrafficStarts);
    Simulator::Stop(trafficStart + trafficTime + MilliSeconds(10));
    const double buildTime = Since(buildStart);

    Clock::time_point runStart = Clock::now();
    Simulator::Run();
    const double runTime = Since(g_trafficStart);
    const double cpuTime = CpuSeconds() - g_cpuAtStart;
    const double initTime = std::chrono::duration<double>(g_trafficStart - runStart).count();
    const uint64_t events = Simulator::GetEventCount() - g_eventsAtStart;
    Clock::time_point destroyStart = Clock::now();
    Simulator::Destroy();
    const double destroyTime = Since(destroyStart);

    uint64_t received = 0;
    for (const Ptr<UdpServer>& server : servers)
    {
        received += server->GetReceived() - 1; // without the ARP packet
    }
    const uint64_t sent = static_cast<uint64_t>(packets) * flows.size();
    const double simTime = trafficTime.GetSeconds();
    const double rss = g_rssAtStart;
    const double peak = std::max(rss, MemoryMb("VmHWM")); // VmHWM can lag behind VmRSS

    std::cout << std::fixed << std::setprecision(3);
    std::cout << "P4sim benchmark: " << topo << ", " << ports << " ports, " << switches.GetN()
              << " switches, " << nHosts << " hosts, " << flows.size() << " flows of " << packets
              << " packets, " << frameSize << "-byte frames, " << linkRate << " links, load "
              << load << "\n"
              << "  wall clock: build " << buildTime << " s, switch init " << initTime
              << " s, traffic " << runTime << " s (CPU " << cpuTime << " s), destroy "
              << destroyTime << " s\n"
              << "  packets: sent " << sent << ", received " << received << ", frames sent by "
              << "switches " << g_switchFrames << ", events " << events << "\n"
              << std::setprecision(0) << "  received packets per wall-clock second "
              << received / runTime << ", switch frames per wall-clock second "
              << g_switchFrames / runTime << "\n"
              << std::setprecision(5) << "  simulated / wall-clock time " << simTime / runTime
              << "\n"
              << std::setprecision(1) << "  memory: resident after init " << rss << " MB, peak "
              << peak << " MB\n";
    std::cout << std::setprecision(6) << "RESULT topo=" << topo << " ports=" << ports
              << " switches=" << switches.GetN() << " hosts=" << nHosts << " flows=" << flows.size()
              << " frame=" << frameSize << " packets=" << packets << " load=" << load
              << " sent=" << sent << " received=" << received << " frames=" << g_switchFrames
              << " events=" << events << " sim_s=" << simTime << " build_s=" << buildTime
              << " init_s=" << initTime << " run_s=" << runTime << " cpu_s=" << cpuTime
              << " destroy_s=" << destroyTime << " rx_pps=" << received / runTime
              << " frames_pps=" << g_switchFrames / runTime << " sim_wall=" << simTime / runTime
              << " rss_mb=" << rss << " peak_mb=" << peak << std::endl;

    return p4sim_example::CheckDelivery(sent * payload, received * payload, "the receivers");
}
