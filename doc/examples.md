# Examples

Run an example from the ns-3 folder:

```bash
./ns3 run p4-v1model-ipv4-forwarding
./ns3 run "p4-basic-example --ns3::P4SwitchNetDevice::BmLogLevel=trace"  # with the BMv2 log in /tmp
./ns3 run "p4-source-routing --PrintHelp"                                 # the options of an example
```

Each example checks its result: it prints `[PASS]` or `[FAIL]`, and exits with 1 if a check
fails. `--MinDelivery=0` turns off the check that the packets arrive, for experiments that
lose packets on purpose. `./test.py` runs every example below, with the arguments in
[`test/examples-to-run.py`](../test/examples-to-run.py).

Ten examples follow exercises of [p4lang/tutorials](https://github.com/p4lang/tutorials);
[tutorials.md](tutorials.md) maps every exercise to its example.

## List

The architecture is the value of the `P4SwitchArch` attribute. A switch has two kinds of
port ([switch.md](switch.md)): **switched Ethernet**, a `SwitchedEthernetChannel` per
port, set up by `SwitchedEthernetHelper`; and **bridge** ports, ordinary ns-3 devices
(CSMA, or the P4 point-to-point device of `P4PointToPointHelper`) added with
`P4Helper::Install(node, devices)`.

| Example | What it shows | Architecture | Ports | P4 files (`examples/p4src/`) |
|---|---|---|---|---|
| `p4-hello` | The first example, and a test bed for own P4 programs: `--json`, `--flowTable`, `--hosts` ([getting-started.md](getting-started.md)) | v1model | switched Ethernet | `hello` |
| `p4-v1model-ipv4-forwarding` | Two hosts and a switch with IPv4 forwarding; `--model=1` runs an ns-3 bridge instead, as a baseline | v1model | switched Ethernet | `simple_v1model` |
| `p4-v1model-ipv4-forwarding-bridge` | The same over bridge ports: `--channelType=p2p` (default) or `csma` | v1model | P4 point-to-point or CSMA | `simple_v1model` |
| `p4-psa-ipv4-forwarding` | Two hosts and a switch with IPv4 forwarding | PSA | CSMA | `simple_psa` |
| `p4-psa-meter` | A policer: a two-rate three-color `Meter` per port drops the frames over the peak rate, and a `Counter` counts each color; the control plane sets the rates and reads the counter with `P4RuntimeApi` | PSA | switched Ethernet | `psa_meter` |
| `p4-psa-ecmp` | ECMP: the CRC-16 of the 5-tuple (`Hash`) spreads the flows over two links, all packets of a flow on one; a `Counter` of the next switch shows which link each flow took | PSA | switched Ethernet | `psa_ecmp` |
| `p4-pna-ipv4-forwarding` | Two hosts and a NIC-style switch with IPv4 forwarding | PNA | CSMA | `simple_pna` |
| `p4-basic-example` | Four hosts and four switches with IPv4 forwarding and ARP (tutorial `basic` [1]) | v1model | CSMA | `p4_basic` |
| `p4-basic-controller` | `p4-basic-example` with flow entries that `P4Controller` changes during the simulation | v1model | CSMA | `p4_basic` |
| `p4-controller-action-profile` | `P4Controller` with an action profile (indirect table) | v1model | CSMA | `action_profile` |
| `p4-l2-learning` | L2 learning: the switch floods frames to unknown addresses and sends a digest for each unknown source; `P4Controller` learns the ports from the digests and fills the tables. `--learn=0` ignores the digests | v1model | switched Ethernet | `l2_learning` |
| `p4-basic-tunnel` | A tunnel with a custom header (tutorial `basic_tunnel` [2]) | v1model | P4 point-to-point | `basic_tunnel` |
| `p4-firewall` | A stateful TCP firewall: connections opened from inside pass, those opened from outside are dropped (tutorial `firewall` [3]) | v1model | CSMA | `firewall` |
| `p4-calc` | The switch answers calculator requests (tutorial `calc` [4]) | v1model | CSMA | `calc` |
| `p4-l3-router` | Three routers in a line with L3 forwarding | v1model | CSMA | `l3_router` |
| `p4-link-monitoring` | In-band probes that collect link utilisation (tutorial `link_monitor` [5]) | v1model | CSMA | `link_monitor` |
| `p4-source-routing` | Source routing with a header stack; `--path` gives the egress ports, and a frame without source routes is dropped (tutorial `source_routing` [6]) | v1model | CSMA | `source_routing` |
| `p4-ecn` | ECN: a switch marks the ECN-capable packets that find a long queue, while another flow congests a 512 kbps link (tutorial `ecn` [8]); `--json` runs your own solution | v1model | switched Ethernet | `ecn` |
| `p4-mri` | Multi-hop route inspection: every switch adds its ID and queue depth to an IPv4 option (tutorial `mri` [9]); `--json` runs your own solution | v1model | switched Ethernet | `mri` |
| `p4-multicast` | Frames to unknown addresses go to a multicast group, without the copy for the ingress port; the hosts learn MAC addresses through it with ARP (tutorial `multicast` [10]); `--json` runs your own solution, `--arch=3` the pipeline core | v1model | switched Ethernet | `multicast` |
| `p4-queue-test` | Three UDP flows with different priorities through one switch | v1model | P4 point-to-point | `qos` |
| `p4-priority-queues` | Strict-priority queues: the P4 program maps a UDP port to priority 7, so a small flow passes a congested port without queueing delay; the egress counts time in the queue and queue depth per queue in registers. `--priority=0` puts both flows in one queue | v1model | switched Ethernet | `queueing` |
| `p4-latency` | What makes up the one-way delay through a switch: serialisation, propagation, `PipelineDelay` and queueing, which the P4 program measures itself (`deq_timedelta`) | v1model | switched Ethernet | `queueing` |
| `p4-codel` | CoDel in the egress, as a programmable switch runs it [12]: two TCP flows through a 100 Mbps port with a queue of 1000 packets; CoDel keeps the time in the queue below its 5 ms target instead of about 99 ms, at the same goodput. `--aqm=none` turns it off; `--model=ns3` runs an ns-3 router with `CoDelQueueDisc` instead, as a baseline | v1model | switched Ethernet | `codel` |
| `p4-red` | RED with ECN in the egress: a moving average of the queue depth decides which packets to mark (ECN-capable TCP) or, with `--ecn=0`, to drop; the queue stays short and the link busy | v1model | switched Ethernet | `red` |
| `p4-pifo-stfq` | Programmable scheduling (`QueueScheduler` `ns3::P4PifoScheduler`) [13]: the ingress computes the ranks of start-time fair queueing [14], weights 1:1:2 from the flow table, and three UDP flows of 60 Mbps share a 100 Mbps port 25:25:50 %. `--scheduler=strict` serves one FIFO instead: about a third each | v1model | switched Ethernet | `stfq` |
| `p4-pifo-las` | Least attained service [15]: the rank of a packet is the bytes its TCP flow sent before it, so short flows pass two long ones without the switch knowing flow sizes. Four switches side by side with the same flows: FIFO, SP-PIFO [16] and AIFO [17] (the same ranks on a switch without PIFOs) and the PIFO; it prints the flow completion times of the short flows | v1model | switched Ethernet | `las`, `pifo_approx` |
| `p4-pifo-edf` | Earliest deadline first: the rank is the arrival time plus the deadline of the packet's class (1, 2 and 4 ms, from the flow table); three UDP flows keep a 100 Mbps port 94 % busy. FIFO, SP-PIFO, AIFO and PIFO side by side; the egress counts the packets that waited longer than their deadline | v1model | switched Ethernet | `edf`, `pifo_approx` |
| `p4-pifo-hpfq` | Hierarchical fair queueing [18] with a PIFO tree (`QueueScheduler` `ns3::P4PifoTreeScheduler`, `root(a(a1,a2),b)`): classes A and B share a 100 Mbps port 1:1, flows A1 and A2 share class A 1:1; the ingress computes a rank per level and the egress keeps a virtual time per node. Next to it, flat STFQ with weights 1:1:2. Both give 25:25:50 %; when A1 stops, flat STFQ gives B1 two thirds, the tree keeps half for class A | v1model | switched Ethernet | `hpfq`, `stfq` |
| `p4-pifo-shaping` | Strict priority with a rate limit, by shaping in a PIFO tree [13] (`root(a,b)`): class A has priority, and the token bucket of its node (`NodeRates=a:30Mbps`) limits how often the root schedules it; at most 32 packets per class (`NodeLimits`). The P4 program only classifies. Two UDP flows of 80 Mbps into 100 Mbps: with the limit of 30 Mbps, A gets 30 and B the rest; when B stops, A still gets only 30 and the port idles. Next to it, the same tree without the limit: A takes what it sends | v1model | switched Ethernet | `shaping` |
| `p4-spine-leaf-topo` | A spine-leaf network with ECMP load balancing (tutorial `load_balance` [7]) | v1model | CSMA and P4 point-to-point | `load_balance` |
| `p4-topo-fattree` | A k-ary fat tree with generated flow tables (`FattreeTopoHelper`, `BuildFlowtableHelper`); `--model=1` runs ns-3 bridges instead | v1model | CSMA and P4 point-to-point | `fat-tree` |
| `topo-fattree` | The same fat tree from plain ns-3 nodes, without P4, as a baseline | – | CSMA | – |
| `p4-benchmark` | Packets per wall-clock second of one switch under saturating traffic, or of a k-ary fat tree, with the run time of each phase and the memory ([performance.md](performance.md)); `--ports=ns3` runs an ns-3 bridge instead | v1model | switched Ethernet or CSMA | `simple_v1model`, `fat-tree` |
| `p4-ipv4-animation` | IPv4 forwarding with a NetAnim trace (`p4-ipv4-animation.xml`); needs the ns-3 module `netanim`, which the quick installation does not build | v1model | CSMA | `simple_v1model` |
| `p4-voq-fabric-integration` | The VOQ + fabric traffic manager (`EnableVoqFabric`) end to end, and the default path | v1model | switched Ethernet | `simple_v1model` |
| `p4-voq-fabric-throughput` | Goodput of the traffic manager path under overload | v1model | switched Ethernet | `simple_v1model` |
| `p4-voq-fabric-priority` | Strict priority in the traffic manager: two flows into one port | v1model | switched Ethernet | `qos` |
| `p4-custom-header-test` | Builds, serialises and parses a `CustomHeader` (no switch) | – | – | – |
| `p4-p2p-custom-header-test` | Two P4 point-to-point devices add and parse a custom header (no switch) | – | P4 point-to-point | – |

[traffic-manager.md](traffic-manager.md) explains the three `p4-voq-fabric-*` examples.

`p4-codel` and `p4-red` do active queue management where a switch such as Tofino does
it: in the egress pipeline, which runs when a packet leaves its queue and sees its time
in the queue (`deq_timedelta`) and the depth it found (`enq_qdepth`). CoDel [11] drops
there, as it drops at dequeue, with the state machine of RFC 8289. Its control law,
interval / √count, comes from a table (`control_law.py` writes its entries), as a
switch cannot take a square root. Both programs use the metadata of the output queues,
the default path of the switch; with `EnableVoqFabric`, `enq_qdepth` and `deq_qdepth`
describe other queues. The network and the measurements are in
`examples/aqm-example.h`: the goodput and the time in the queue cover the flows in
steady state, from 1 s until they stop sending; the drops cover the whole run, as an
AQM acts mostly when the flows start.

`p4-codel --model=ns3` runs the same network with an ns-3 router and ns-3's
`CoDelQueueDisc` (or a FIFO) instead of the switch, and gives nearly the same result
(ns-3.39, 10 s):

| Queue of the 100 Mbps port | Goodput | Time in the queue: mean | max | Dropped by CoDel |
|---|--:|--:|--:|--:|
| P4 switch, CoDel in the egress | 95.4 Mbps | 2.8 ms | 14 ms | 14 |
| ns-3 router, `CoDelQueueDisc` (`--model=ns3`) | 95.7 Mbps | 2.0 ms | 31 ms | 19 |
| P4 switch, no AQM (`--aqm=none`) | 95.6 Mbps | 98.9 ms | 121 ms | – |
| ns-3 router, FIFO of 1000 packets | 96.4 Mbps | 97.9 ms | 120 ms | – |

(The ns-3 links carry 2 bytes of PPP header instead of 14 of Ethernet, hence slightly
more goodput. ns-3.49 gives 3.8 ms for the switch and 4.2 ms for the router.) The
goodput of `p4-red` depends on its random marks (`--RngRun`): its thresholds lie below
the bandwidth-delay product of the flows, so the link idles when both slow down at
once: 74 to 96 Mbps over eight seeds with ns-3.39.

`p4-pifo-las` and `p4-pifo-edf` build their network four times in one simulation and
give each the same traffic (`examples/pifo-example.h`); only the way the switch serves
the ranks differs. SP-PIFO and AIFO are P4 controls in `examples/p4src/pifo_approx/`
for a switch with the usual eight priority queues; the register `approximation` of the
program switches them on. With ns-3.39 and the default arguments:

| `p4-pifo-las` | Short flows: mean FCT | median | max | Long flows: goodput |
|---|--:|--:|--:|--:|
| FIFO | 52.5 ms | 50.5 ms | 87 ms | 85.1 Mbps |
| SP-PIFO | 5.7 ms | 6.2 ms | 11 ms | 85.1 Mbps |
| AIFO | 21.9 ms | 6.9 ms | 214 ms | 51.9 Mbps |
| PIFO | 5.7 ms | 6.2 ms | 11 ms | 85.2 Mbps |

SP-PIFO comes close to the PIFO. AIFO keeps the queue short but only drops: LAS ranks
grow over the life of a flow, so a long flow's own earlier packets have the smaller
ranks, and AIFO drops it, its retransmissions too, whenever the queue holds more than
an eighth of its capacity. Each lost retransmission costs TCP a timeout of 200 ms,
which shows in the long flows' goodput and in the slowest short flows. Over eight
seeds (`--seconds=1`), the PIFO's mean FCT is 7 to 17 times below the FIFO's,
SP-PIFO's at most 1.2 times the PIFO's, and AIFO's long flows get 19 to 74 Mbps.
ns-3.49's TCP loses more behind the FIFO (mean FCT 53 to 138 ms, against 46 to 84 ms)
and less with AIFO (long flows 52 to 86 Mbps); the PIFO and SP-PIFO give nearly the
same times as with ns-3.39.

| `p4-pifo-edf`: missed deadlines | class 0 (1 ms) | class 1 (2 ms) | class 2 (4 ms) |
|---|--:|--:|--:|
| FIFO | 23.3 % | 7.7 % | 0 % |
| SP-PIFO | 0 % | 0 % | 7.5 % |
| AIFO | 12.6 % | 0 % | 1.2 % (dropped) |
| PIFO | 0.6 % | 1.0 % | 0.7 % |

SP-PIFO's bounds settle into one class per priority, which is strict priority: the
class with the loosest deadline pays for it. EDF spreads its few misses over the
classes. Over twelve seeds, the class that missed most missed for 0 to 7.9 % of its
packets with the PIFO and 14 to 26 % with the FIFO; ns-3.49 gives the same numbers.

`p4-pifo-hpfq` builds its network twice, with the same three UDP flows: A1 at
120 Mbps, A2 at 60 Mbps, B1 at 80 Mbps (`--rateA1` and so on). Each sends more
than its share, and A1 and A2 differ, so that class A splits evenly only if node
`a` is fair. A1 stops after 1 s. The shares of the received bytes (ns-3.39,
default arguments):

| `p4-pifo-hpfq` | A1 | A2 | B1 | without A1: A2 | B1 |
|---|--:|--:|--:|--:|--:|
| flat STFQ, one PIFO, weights 1:1:2 | 25.0 % | 25.0 % | 50.0 % | 33.3 % | 66.7 % |
| HPFQ, PIFO tree `root(a(a1,a2),b)` | 25.0 % | 25.0 % | 50.0 % | 50.0 % | 50.0 % |

Each flow may run at most `MAX_AHEAD` ahead of its class's virtual time, which
also bounds its class at the root. A bound on the class as well would give the
class's places in the queue to whichever flow comes first: A1 would get about
33 % and A2 17 % (measured before this was fixed).

In the tree, the root orders the classes by their start times in the root's virtual
time, and node `a` orders its flows by their start times in its own. A packet's
rank at the root says which class goes next, not which packet: the packet that
leaves may be another one of that class. So the egress takes each node's virtual time,
the rank the node gave out last, from `DequeueRankFields`. In this example the
packet's own ranks would do as well (the shares stay the same): all flows stay
backlogged, so their start times follow their own finish times, and the virtual
time matters only for the limit on running ahead. A flow or class that pauses and
sends again starts at its node's virtual time, so there it counts more (not
measured). Over twelve seeds the tree gives 25.0, 25.0 and 50.0 %, then 49.9 to
50.1 %; ns-3.49 gives the same numbers.

`p4-pifo-shaping` builds its network twice, with the same two UDP flows of
80 Mbps; B1 stops after 1 s. The rates of the Ethernet frames that arrived, in
Mbps (ns-3.39, default arguments; "sent" is what A1 sent in the same time):

| `p4-pifo-shaping` | A1 | B1 | without B1: A1 | without B1: port |
|---|--:|--:|--:|--:|
| priority (A1 sent 82.9, then 81.3) | 83.0 | 17.0 | 81.3 | 81.3 |
| priority + shaping, A ≤ 30 Mbps | 30.0 | 70.0 | 30.0 | 30.0 |

Without the limit, A1 gets what it sends: it has priority and sends less than
the port takes (83.0 against 82.9 Mbps in the first window: a few packets that
were queued at the window's start arrive in it). Its source has random times
between the packets (Poisson, 80 Mbps on average, 83.4 Mbps of frames), so what
it sends varies from window to window, by about 1 % (0.9 Mbps) for the 8000
packets of a window: 82.9 Mbps in the first window and 81.3 in the second with
the default seed. A1 does not lose anything when B1 stops; over twelve seeds
(the default one included) the second window gives 81.3 to 85.2 Mbps, and in
half of them more than the first. The example therefore compares A1 with what it
sent, not with 83.4. With the limit, A1 gets exactly 30.0 Mbps in both windows:
the shaper lets its packets go at a fixed rate.

The shaper is the token bucket of node `a` (`NodeRates=a:30Mbps`, burst 0): a
reference to `a` enters the root once the bucket holds the bytes of its packet,
so the root does not see class A before then, and B goes first even though A
has priority. Each class may have 32 packets in the queues (`NodeLimits`); more
are dropped when they arrive, so a held class does not fill the tree, whose
buffer the classes share. A weight instead of the limit would give A the whole
port once B stops; the shaper does not. Over twelve seeds A gets 30.0 Mbps in
both phases, and ns-3.49 gives the same numbers; with `--limit=10Mbps` or
`50Mbps` A gets that limit, with `90Mbps` (more than it sends) what it sends.
`--burst=3000` lets 3000 bytes of A pass at once after an idle time and leaves
the rates over a window as they are. Until the bucket was built in, `shaping.p4`
computed the same shaper with registers (`ShapingFields`); the bucket gives the
same numbers and drops.

Results of the examples in the paper are in
[p4sim-artifact-icns3](https://github.com/HapCommSys/p4sim-artifact-icns3).

## P4 files

Each folder of `examples/p4src/` holds:

- the P4 program (`.p4`) and the program compiled by `p4c` for BMv2 (`.json`);
- one flow table per switch, `flowtable_<i>.txt`: commands of `simple_switch_CLI`
  (v1model), `psa_switch_CLI` (PSA) or `bm_CLI` (PNA), run when the switch starts;
- `topo.txt`, if the example reads its topology from a file (`P4TopologyReaderHelper`).

`topo.txt` starts with the numbers of switches, hosts and links. The switches are nodes
`0` to `switches - 1`, the hosts follow. Then comes one line per link,
`<node> <h|s> <node> <h|s> <data rate> <delay>`, and one line per switch,
`<switch> <function>`. The ports of a switch are numbered in the order of its links.

An example reads its files through `GetP4ExamplePath()` (`ns3/format-utils.h`), which
returns `examples/p4src` in the p4sim folder of the build, so no path needs to be set.

Contributions are welcome: a new example needs its program in `examples/p4src/`, an entry
in `examples/CMakeLists.txt`, and a line in `test/examples-to-run.py`.

## References

1. [p4lang/tutorials: basic](https://github.com/p4lang/tutorials/tree/master/exercises/basic)
2. [p4lang/tutorials: basic_tunnel](https://github.com/p4lang/tutorials/tree/master/exercises/basic_tunnel)
3. [p4lang/tutorials: firewall](https://github.com/p4lang/tutorials/tree/master/exercises/firewall)
4. [p4lang/tutorials: calc](https://github.com/p4lang/tutorials/tree/master/exercises/calc)
5. [p4lang/tutorials: link_monitor](https://github.com/p4lang/tutorials/tree/master/exercises/link_monitor)
6. [p4lang/tutorials: source_routing](https://github.com/p4lang/tutorials/tree/master/exercises/source_routing)
7. [p4lang/tutorials: load_balance](https://github.com/p4lang/tutorials/tree/master/exercises/load_balance)
8. [p4lang/tutorials: ecn](https://github.com/p4lang/tutorials/tree/master/exercises/ecn)
9. [p4lang/tutorials: mri](https://github.com/p4lang/tutorials/tree/master/exercises/mri)
10. [p4lang/tutorials: multicast](https://github.com/p4lang/tutorials/tree/master/exercises/multicast)
11. [RFC 8289: Controlled Delay Active Queue Management](https://www.rfc-editor.org/rfc/rfc8289)
12. R. Kundel et al.: P4-CoDel: Active Queue Management in Programmable Data Planes.
    IEEE NFV-SDN 2018
13. A. Sivaraman et al.: Programmable Packet Scheduling at Line Rate. ACM SIGCOMM 2016
14. P. Goyal, H. M. Vin, H. Cheng: Start-Time Fair Queueing: A Scheduling Algorithm for
    Integrated Services Packet Switching Networks. IEEE/ACM Transactions on Networking,
    1997
15. I. A. Rai, G. Urvoy-Keller, E. W. Biersack: Analysis of LAS Scheduling for Job Size
    Distributions with High Variance. ACM SIGMETRICS 2003
16. R. Alcoz, A. Dietmüller, L. Vanbever: SP-PIFO: Approximating Push-In First-Out
    Behaviors using Strict-Priority Queues. USENIX NSDI 2020
17. Z. Yu et al.: Programmable Packet Scheduling with a Single Queue. ACM SIGCOMM 2021
18. J. C. R. Bennett, H. Zhang: Hierarchical Packet Fair Queueing Algorithms. IEEE/ACM
    Transactions on Networking, 1997
