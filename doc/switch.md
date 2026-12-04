# Switched Ethernet: switch and host devices

A switched-Ethernet port connects a P4 switch to one device over its own
full-duplex `SwitchedEthernetChannel`. A switch can also have bridge ports
(see the [README](../README.md#switch-ports)).

## Devices and helpers

- **`P4SwitchNetDevice`** (on the switch node) runs the P4 program. A frame that
  arrives on a port goes through the pipeline, and the program picks the output
  ports. `P4Helper` creates it; its attributes are the P4 ones (`JsonPath`,
  `FlowTablePath`, `P4SwitchArch`, `SwitchRate`, ...).
- **`SwitchedEthernetHostDevice`** (on each host) is a plain Ethernet NIC. It adds
  the Ethernet header, puts the frames on the channel one at a time from its
  transmit queue, and passes received payloads up to the IP stack.
  `SwitchedEthernetHelper` creates it. It cannot be a bridge port of a switch
  (`AddBridgePort()` refuses it): a switch connects to a `SwitchedEthernetChannel`
  with `Attach()`.

`SwitchedEthernetHelper::Install(sw, hosts)` creates, for each host, a channel
(the switch at one end, the host at the other) and the host's device, and returns
the host devices. Its channel attributes are `DataRate`, `Delay` and `Framing`.

```cpp
P4Helper p4;
p4.SetDeviceAttribute("JsonPath",      StringValue(jsonPath));
p4.SetDeviceAttribute("FlowTablePath", StringValue(flowTable));
p4.SetDeviceAttribute("P4SwitchArch",  UintegerValue(0));  // v1model
Ptr<P4SwitchNetDevice> sw =
    DynamicCast<P4SwitchNetDevice>(p4.Install(switchNode).Get(0));

SwitchedEthernetHelper eth;
eth.SetChannelAttribute("DataRate", StringValue("1Gbps"));
eth.SetChannelAttribute("Delay",    StringValue("0.01ms"));
NetDeviceContainer hostDevs = eth.Install(sw, terminals);
// hostDevs.Get(i) is the device of terminals.Get(i)
```

## Pipeline and queues of the switch

On v1model and PSA, a frame that arrives on a port enters the input buffer of
the pipeline (`InputBufferSizeLow` packets), passes the P4 pipeline and waits in
the output queues (`QueueBufferSize` packets each) until its port is free;
[event-driven-tm-scheduler.md](event-driven-tm-scheduler.md) describes how a port
takes its next frame. PNA takes the same path with an input buffer of 1024
packets. The pipeline core sends a frame to its port after the pipeline (and
`PipelineDelay`), without input buffer or output queues: its egress runs right
after the ingress, for the frame and for each copy that the packet replication
engine makes (multicast groups, clones). A resubmitted packet passes the ingress
again at once, a recirculated one after the `PipelineDelay` of its pass. Copies
of one packet for the same port therefore reach it at the same time: a
switched-Ethernet port sends the first and drops the others. A frame and its
copies make at most `P4CorePipeline::MAX_PASSES` (4096) passes at one point in
time; further copies are dropped, with a warning, so that a program that
resubmits, recirculates without a delay or clones without end cannot stop the
simulation. The attributes of `P4SwitchNetDevice` set the timing:

- **`SwitchRate`** (v1model and PSA) models a slower switch, such as a software
  switch: an idle pipeline takes a packet at once, and packets that arrive while
  it is busy wait in the input buffer, or are dropped (`MacRxDrop`) when it is
  full. Resubmitted and recirculated passes count too. With the default, 0, only
  the links limit the traffic, as in a hardware switch. A resubmitted pass then
  takes no simulated time; without `PipelineDelay`, nor does a recirculated
  one, nor an egress clone that the egress drops again before it reaches a
  port. A packet and its copies therefore go back into the pipeline
  (resubmit, recirculation, egress clone) at most
  `P4SwitchCore::MAX_REENTRIES` (4096) times at one point in time. Further
  copies are dropped, with a warning on stderr, so that a program that passes
  packets on without end cannot stop the simulation; BMv2 would pass them for
  ever.
- **`PipelineDelay`** adds a fixed latency to every packet instead and does not
  change the throughput.
- **`TransferBufferSize`** stands for the port queue after the egress of a
  hardware switch (v1model and PSA): a port takes packets from the output queues
  while this buffer has room, and they pass the egress then. A frame in the
  buffer is not overtaken any more: a high-priority packet that arrives later
  waits behind it. The backlog of a congested port stays in the output queues,
  where the priorities apply, and `enq_qdepth`/`deq_qdepth` count only those. On
  v1model, `deq_timedelta` likewise ends when the packet leaves its output queue:
  it does not contain the wait in this buffer. A port can hold
  `TransferBufferSize` more frames than `QueueBufferSize` allows.
- **`EnableSwap`** allows swapping the P4 program at run time. The swap waits
  until the switch holds no packet, the frames in the transfer buffers included;
  frames that arrive meanwhile wait and use the new program. On PNA it does not
  wait for the frames in the output queues ([TODO.md](TODO.md)).

The flow-table file (`FlowTablePath`) holds commands of `simple_switch_CLI`
(v1model and the pipeline core), `psa_switch_CLI` (PSA) or `bm_CLI` (PNA). On
v1model, PSA and the pipeline core, besides the table commands, it can use
`mirroring_add` and `mirroring_add_mc`, on v1model and PSA `set_queue_depth` and
`set_queue_rate`, and on v1model and the pipeline core `mirroring_delete`: BMv2 1.15.8's `psa_switch_CLI` stops at `mirroring_delete`, as
at any failed mirroring command, and skips the rest of the file. P4sim prints the
commands that fail, with the file and the line; a flow-table file that cannot be
opened ends the simulation. Empty lines and lines that start with `#` are skipped.

With `FlowTableLoader` `Auto` (the default), P4sim runs these commands in the
process (`P4FlowTableLoader`), as the CLI would: the same names (also unique
suffixes such as `ipv4_lpm` for `MyIngress.ipv4_lpm`), the same values (decimal,
`0x` hex, IPv4, IPv6 and MAC addresses by field width, `lpm` `value/length`,
`ternary` `value&&&mask`, `range` `low->high`, the priority last for ternary and
range tables), the same BMv2 calls in the same order (so `mc_node_create` gives
the handles that later `mc_node_associate` lines use) and the same error
messages. It runs `table_add`, `table_set_default`, `table_set_timeout`,
`mc_mgrp_create`, `mc_node_create`, `mc_node_associate`, `mc_set_lag_membership`,
`meter_set_rates`, `meter_array_set_rates`, `counter_write`, `register_write` and
the mirroring and queue commands above. A file with any other command, or with
a value at which the CLI itself would stop (an IPv4 byte above 255, for
example), runs in the CLI as a whole, with a warning on stderr that names the
command (once per command while the program runs). `Cli` always runs the CLI,
a Python program per switch: about 85 ms per switch and 0.2 ms per entry,
against 3 µs per entry in the process
([performance.md](performance.md)). The in-process load starts no Thrift server;
the CLI does. To connect a runtime CLI of your own to a switch (`ThriftPort`),
set `StartThriftServer` to true: the switch then starts its server after the
flow table (`P4SwitchCore::StartThriftServer()`, `IsThriftServerStarted()`).
A switch reserves its port at start-up, but its server binds the port only when
it starts; if a program other than P4sim takes the port meanwhile, BMv2 cannot
bind it and the simulation ends. `StartThriftServer` closes that gap.

## Queue schedulers

The output queues of a v1model or PSA switch are a module of their own, a
`P4QueueScheduler` (`utils/p4-queue-scheduler.h`): it holds the packets that
have passed the ingress, picks the next packet of a port when the port can take
one, and drops packets when it is full. The attribute `QueueScheduler` chooses
it by its type, with its own attributes:

```cpp
p4.SetDeviceAttribute("QueueScheduler", StringValue("ns3::P4StrictPriorityScheduler"));
// a scheduler with attributes: "ns3::<type>[<attribute>=<value>|<attribute>=<value>]"
```

`ns3::P4StrictPriorityScheduler`, the default, works as BMv2's simple_switch:
each port has one FIFO per priority (`standard_metadata.priority`, 0 to 7) of
`QueueBufferSize` packets, and sends from the highest priority that has a packet
allowed to leave; a full queue drops the arriving packet. `set_queue_depth` and
`set_queue_rate` set the capacity and a packet rate of a queue; `enq_qdepth`,
`deq_qdepth` and `qid` describe the packet's queue. `GetDrops()` counts the
packets that the queues dropped (`GetCore()->GetQueueScheduler()->GetDrops()`).
A PSA switch works as BMv2's psa_switch built with priority queues
(`SSWITCH_PRIORITY_QUEUEING_ON`, which the stock psa_switch leaves off): priority
0 is served first, so the switch puts a packet of priority p
(`intrinsic_metadata.priority`) into queue 7 − p. PSA programs have no such
field, so every packet goes to queue 7, which makes one FIFO per port, as in the
stock psa_switch. `set_queue_depth` and `set_queue_rate` with a priority (in the
flow table file; psa_switch_CLI has only the forms for a port and for all ports)
name the queue. PSA has no queueing metadata.

A new scheduler derives from `P4QueueScheduler`. The switch gives it every
packet that leaves the ingress, with the metadata it needs (`Enqueue()`), and
asks for the next packet of a port when the port can take one (`Dequeue()`,
`GetNextDequeueTime()`); it passes `set_queue_depth` and `set_queue_rate` on.
A scheduler may name up to sixteen fields of the P4 program's user metadata that
the switch reads for it when a packet enters the queues (`GetInputFields()`, in
`P4QueueMetadata::fields`, with the switch's clock in
`P4QueueMetadata::timestamp`), and up to sixteen that the switch writes before
the egress control with the values that `Dequeue()` returns (`GetOutputFields()`,
`P4DequeueInfo::fields`; in PSA after the egress parser); the switch looks them
up as `RankField` below. In a PSA program the ingress and the egress share the
fields of a user metadata type: a rank that the ingress writes into `meta.rank`
is the field `metadata_t.rank` of both. The PSA standard metadata
(`psa_ingress_output_metadata` and the like) is no user metadata: a scheduler
cannot read or write it.
The scheduler's own settings are attributes of its `TypeId`. A scheduler other
than the default works with v1model and PSA switches, not with the PNA NIC,
`EnableVoqFabric` or a target profile without queues; the switch stops with a
message otherwise.

### PIFOs: programmable scheduling

`ns3::P4PifoScheduler` gives each port one PIFO (push-in first-out queue [1])
instead of eight priority queues: the P4 program writes a rank into a field of
its user metadata, and the port sends the packet with the smallest rank first;
packets of equal rank leave in the order they came. The switch reads the rank
when the packet enters its queue, after the ingress.

```cpp
p4.SetDeviceAttribute("QueueScheduler", StringValue("ns3::P4PifoScheduler"));
p4.SetDeviceAttribute("QueueScheduler",
                      StringValue("ns3::P4PifoScheduler[RankField=prio|DropPolicy=Arriving]"));
```

- `RankField` (default `rank`) names the field: a field of that name in any
  struct of the user metadata, or the full name, such as `metadata_t.rank`, if
  several structs have one. It may have up to 64 bits. A program without such a
  field stops the simulation with a message that lists the metadata fields. A
  program swap (`EnableSwap`) looks up the field of the new program.
- A PIFO holds `QueueBufferSize` packets, for the whole port (strict priority has
  that many per priority); `set_queue_depth` without a priority sets it for one
  port or all ports. When a PIFO is full, `DropPolicy` `LargestRank` (default)
  drops the packet with the largest rank, which is the arriving one if its rank
  is not smaller (of equal ranks, the later one); `Arriving` drops the arriving
  packet, a tail drop. `GetDrops()` counts the drops.
- `enq_qdepth` and `deq_qdepth` count the packets in the port's PIFO, `qid` is 0;
  `priority` chooses no queue. `set_queue_rate` and `set_queue_depth` for one
  priority do not apply and are ignored, with a warning on stderr (once per
  command).
- With one rank for all packets a PIFO is a FIFO, and with rank 7 − priority it
  gives strict priority: the test suite `p4-queue-scheduler` checks that both
  send the same frames at the same times as the priority queues.
- `TransferBufferSize` works as with the priority queues.

[`p4-pifo-stfq`](examples.md) computes the ranks of start-time fair queueing in
the ingress and shares a port by weights. [`p4-pifo-las`](examples.md) (least
attained service: short TCP flows pass long ones) and
[`p4-pifo-edf`](examples.md) (earliest deadline first) compare the PIFO with two
ways to serve the same ranks on a switch without PIFOs, side by side:

- SP-PIFO [2] (`examples/p4src/pifo_approx/sp_pifo.p4`) maps the ranks to the
  eight priority queues of `ns3::P4StrictPriorityScheduler`, with a bound per
  queue that follows the ranks.
- AIFO [3] (`examples/p4src/pifo_approx/aifo.p4`) keeps one FIFO and drops, in the
  ingress, the packets whose rank is large among the last 16 while the queue fills;
  the egress tells the ingress the queue's length.

Both are P4 controls that a program applies after it has computed the rank and
the egress port; `las.p4` and `edf.p4` include them.

### PIFO trees: hierarchical scheduling

One PIFO orders all packets of a port by one rank. Hierarchical policies, such
as sharing a port between classes and each class between its flows, need a PIFO
tree [1]: `ns3::P4PifoTreeScheduler` gives each port a tree of PIFOs.

```cpp
p4.SetDeviceAttribute("QueueScheduler",
                      StringValue("ns3::P4PifoTreeScheduler[Tree=root(a(a1,a2),b)|"
                                  "DequeueRankFields=deq_rank0,deq_rank1]"));
```

- `Tree` (default `root`, a single PIFO) is the shape: a node name, then its
  children in parentheses, separated by commas; at most 4 levels. The leaves are
  numbered in the order of the text: `a1` = 0, `a2` = 1, `b` = 2. Leaves may sit
  at different depths. No spaces in the attribute string: ns-3 stops on them.
- The P4 program writes the packet's leaf into `LeafField` (default `leaf`) and a
  rank per level on the path to that leaf into `RankFields` (default `rank0` to
  `rank3`, from the root down; the tree reads as many as it has levels). In the
  example, `a1` needs `rank0` (the root orders class `a`), `rank1` (`a` orders
  leaf `a1`) and `rank2` (the packets within `a1`); `b` needs `rank0` and `rank1`.
  The fields are found as `RankField` above. A tree of one leaf, such as `root`,
  reads no `LeafField`.
- The leaves hold the packets, the other nodes references to their children. To
  send, the root gives out its smallest reference, which names a child; that
  child gives out its smallest, and so on down to a leaf, whose smallest packet
  leaves. Of equal ranks, the earlier one goes first.
- A reference names a child, not a packet, so the rank that a level above the
  leaf gave out may be another packet's. The switch writes the rank that each
  level gave out into `DequeueRankFields` (one field per level, from the root;
  default none) before the egress; a level below the packet's leaf gets 0. A
  program that keeps a virtual time per node (fair queueing) takes it from there.
- A tree holds `QueueBufferSize` packets for the whole port; a full tree drops
  the arriving packet, and so does a leaf number that the tree does not have
  (with a warning, once). `GetDrops()` counts both. `enq_qdepth` and
  `deq_qdepth` count the packets in the packet's leaf. The queue commands work as
  with `ns3::P4PifoScheduler`. The tree `root` is `ns3::P4PifoScheduler` with
  `DropPolicy` `Arriving`, also for a program without a leaf field; the test
  suite checks that both send the same frames at the same times.
- Shaping (non-work-conserving nodes, the shaping transactions of [1]): an
  element (the packet in its leaf, a reference above) may wait before it enters
  its node, and is not scheduled until then. Two things hold it: the token
  bucket of the node below (`NodeRates`, built in) and a time from the P4
  program (`ShapingFields`). Both are described below.
- Token buckets and backlog limits per node, without P4 code:

  ```cpp
  p4.SetDeviceAttribute("QueueScheduler",
                        StringValue("ns3::P4PifoTreeScheduler[Tree=root(a,b)|"
                                    "NodeRates=a:30Mbps:3000|NodeLimits=a:32,b:32]"));
  ```

  `NodeRates` gives a node a token bucket, `node:rate[:burst]`, separated by
  commas: the rate as ns-3's `DataRate`, the burst in bytes (default 0). It
  limits how fast references to the node enter its parent: one enters once the
  bucket holds the bytes of its packet (the shaping of the PIFO paper). The
  bucket fills at the rate up to the burst, and holds at least one packet. With
  burst 0 the references are spaced by their packets' lengths at the rate (a
  leaky bucket); after an idle time, `burst` bytes pass at once, as with Linux
  `tbf` and `TbfQueueDisc`. Unlike those, the bucket sits in front of the
  parent, not at the output: the parent schedules the references that passed
  by rank, so while it serves a sibling first, they wait there and then leave
  back to back. The rate holds over time; at the output it holds exactly when
  the node has priority over its siblings (as class A in `p4-pifo-shaping`),
  or with the root's rate. The root's rate shapes the port: it sends a packet
  once the root's bucket holds the packet's bytes. The buckets count the frame as it
  entered the switch (`packet_length` in v1model, without preamble and FCS) and
  compute in integers, without drift (the shaper form of GCRA).
- `NodeLimits` caps the packets in a node's subtree, the waiting ones too: a
  packet beyond the limit is dropped when it arrives, and counted in
  `GetDrops()` and `GetNodeDrops("a")`. A shaped class holds its packets until
  its bucket lets them go; a limit keeps it from filling `QueueBufferSize`,
  which all classes of the port share. Each port's tree has its own buckets and
  limits.
- A packet goes up the tree one level at a time: once its element has entered
  a node, the element of the level above waits for its time from the program,
  then for the bucket of the node below, and enters the parent. So a bucket sees
  the elements in the order in which they reach it: when their element below
  entered, or at their time from the program if that is later. Nested rates
  work as nested shapers: in a class of 50 Mbps whose flow `a1` is limited to
  10 Mbps, `a1`'s backlog waits in `a1` and the class's other flows do not wait
  behind it (the test suite checks this). A reference names a node, not a
  packet: a bucket counts the bytes of the packet whose reference it holds,
  while the parent sends the node's smallest packet. The bytes are exact when
  the node sends its packets in their order of arrival (a FIFO leaf, as in
  `p4-pifo-shaping`) and its references reach the bucket in that order too (no
  time from the program holds them and no node below has a rate); otherwise
  the rate holds over time, and short bursts may
  differ by the lengths of the packets. The root's bucket counts the packets
  that leave.
- Times from the P4 program: `ShapingFields` (default none) names a field per
  level, from the root, with a time before which the packet's element of that
  level does not enter its node. At level 0 the element is the root's reference
  to the packet's class, so a time there shapes the class; at the leaf's level
  it holds the packet itself. An element waits at least as long as the one
  below it. The times are in the switch's clock, nanoseconds as
  `ingress_global_timestamp` (PSA: `ingress_timestamp`); a time not after the
  packet's arrival in the queues (0 too) holds nothing. An empty name skips its
  level. Every packet of a
  class shaped this way needs its time: a reference names a node, so one
  without lets one of the class's waiting packets out at once. Times suit
  pacing, the earliest-departure-time model of Carousel [7]: the program gives
  each packet the time at which it may leave, for example a flow's packets a
  fixed gap apart (with `Tree=root|ShapingFields=shape0`; `pace_gap` holds the
  gap of each flow in ns, written by the controller):

  ```p4
  register<bit<64>>(1024) pace_gap; // per flow: ns between its packets
  register<bit<64>>(1024) pace_next; // per flow: when its next packet may leave
  ...
  bit<64> now = (bit<64>) std.ingress_global_timestamp;
  bit<64> gap;
  bit<64> next;
  pace_gap.read(gap, flow);
  pace_next.read(next, flow);
  if (next < now) {
      next = now; // the flow was idle: no credit for it
  }
  meta.shape0 = next; // the packet waits in the leaf until then
  pace_next.write(flow, next + gap);
  ```

  The program computes its times when the packet arrives, unlike the
  transactions of [1], which run for a parent when an element comes out of its
  shaper. An element that waited keeps its place of arrival in its node, so of
  equal ranks it goes before the elements that came while it waited. With
  `NodeRates` too, an element waits for its time first, then for the bucket.
- While all packets of a port wait, the port stays idle (shaping is not
  work-conserving), and the switch wakes it when the root may send next.
  Waiting packets count against `QueueBufferSize`, and in `enq_qdepth` and
  `deq_qdepth` of their leaf.

[`p4-pifo-hpfq`](examples.md) runs hierarchical fair queueing [4] in a tree next to
flat fair queueing in one PIFO: when one flow of a class stops, the tree keeps
its share in the class. [`p4-pifo-shaping`](examples.md) gives a class strict
priority with a rate limit, the token bucket of its node: while another class
sends, the shaped one gets its limit and the other the rest; alone, it still
gets only its limit. Its P4 program only classifies.

PIFO trees come from the hardware design of the PIFO paper [1] and later
hardware, such as BMW-Tree [5], and NIC schedulers such as Loom [6]. The traffic
managers of today's programmable switches (Tofino, for example) have no PIFO
trees: their hierarchical scheduling is fixed function, a few queues per port
with priorities, weights and shapers. SP-PIFO and AIFO above are what such
switches can do. The trees model programmable traffic managers of research
hardware and NICs.

[1] A. Sivaraman et al., "Programmable Packet Scheduling at Line Rate", ACM
SIGCOMM 2016.
[2] R. Alcoz, A. Dietmüller, L. Vanbever, "SP-PIFO: Approximating Push-In
First-Out Behaviors using Strict-Priority Queues", USENIX NSDI 2020.
[3] Z. Yu et al., "Programmable Packet Scheduling with a Single Queue", ACM
SIGCOMM 2021.
[4] J. C. R. Bennett, H. Zhang, "Hierarchical Packet Fair Queueing Algorithms",
IEEE/ACM Transactions on Networking 5(5), 1997.
[5] R. Yao et al., "BMW Tree: Large-scale, High-throughput and Modular PIFO
Implementation using Balanced Multi-Way Sorting Tree", ACM SIGCOMM 2023.
[6] B. Stephens, A. Akella, M. Swift, "Loom: Flexible and Efficient NIC Packet
Scheduling", USENIX NSDI 2019.
[7] A. Saeed et al., "Carousel: Scalable Traffic Shaping at End Hosts", ACM
SIGCOMM 2017.

## Time and random numbers in the P4 program

The timestamps that the P4 program reads count simulation time in nanoseconds
since the switch was created; BMv2 counts microseconds. (`get_time_elapsed` of
`simple_switch_CLI` and `psa_switch_CLI` reports microseconds, as in BMv2.) A
field wraps around
when the time no longer fits:

| Field | Bits | Wraps after |
|---|---|---|
| v1model `ingress_global_timestamp`, `egress_global_timestamp` | 48 | 78 hours |
| v1model `enq_timestamp` | 32 | 4.29 s |
| v1model `deq_timedelta`, the time in the output queue | 32 | 4.29 s |
| PSA `ingress_timestamp`, `egress_timestamp`, PNA `timestamp` | 64 | 585 years |

From 4.29 s after the switch was created, `enq_timestamp` wraps: take the time
in the queue from `deq_timedelta`, not from
`egress_global_timestamp - enq_timestamp`.

A simulation gives the same results every time it runs with the same ns-3 seed
and run number (`RngSeedManager`, `--RngSeed`, `--RngRun`):

- `random()` of v1model and the `Random` extern of PSA and PNA draw from an
  engine of their switch. The switch seeds it from the seed, the run, its node
  id and its device index when it loads its program; a program swap keeps it.
  So each switch draws its own numbers, a switch created during the simulation
  does not change those of the others, and another run gives other numbers.
- `meter.execute_meter()` of v1model and the `Meter` extern of PSA and PNA
  count simulation time from time 0. Direct meters (`direct_meter`) count
  simulation time from the time their switch loaded its program, if BMv2 has
  [patches/bmv2-meter-clock.patch](../patches/bmv2-meter-clock.patch), as
  `install.sh` and the `Dockerfile` build it. BMv2 runs a direct meter inside
  its match table, so P4sim gives all of BMv2's meters the simulation time as
  their clock. With another BMv2 a direct meter counts wall-clock time, so its
  colors depend on how fast the simulation runs, and the switch warns once per
  direct meter when it loads the program.

## Timing on the wire

A frame takes (its bytes × 8 / `DataRate`) on the wire, then `Delay` to reach
the far end, which gets it whole (store and forward). The defaults are 10 Gbps
and no delay. The sender can start the next frame as soon as the last bit of
the previous one has left; it does not wait for the propagation delay. The
channel keeps the exact times, so that rounding to the simulator's 1 ns
resolution does not add up over back-to-back frames.

By default a frame takes only its own bytes. Real Ethernet puts more on the
wire; set `Framing` to `Ethernet` to model it (IEEE 802.3, the same for every
data rate):

| On the wire | Bytes |
|---|---|
| preamble and start-of-frame delimiter | 8 |
| frame check sequence (FCS) | 4 |
| padding of a frame shorter than 60 bytes (64 with the FCS) | up to 60 |
| interframe gap before the next frame | 12 |

```cpp
eth.SetChannelAttribute("Framing", StringValue("Ethernet"));
```

A 1500-byte IP packet (a 1514-byte frame) then takes 1526 bytes on the wire and
a 12-byte gap, and a 100 Gbps link carries at most 148.8 million minimum frames
per second. These bytes only take time: the far end receives the frame as it was
sent. The line coding and FEC of the physical layer (8b/10b, 64b/66b, RS-FEC)
are not added: Ethernet runs the line faster to absorb them, so the data rate is
the nominal one, on copper and fibre alike.

The P4 point-to-point device (`CustomP2PNetDevice`, installed by
`P4PointToPointHelper`) has the same `Framing` attribute; set it on both ends of
the link. A P4 switch frees such a bridge port when the device has sent the
frame, with its framing:

```cpp
p2p.SetDeviceAttribute("Framing", StringValue("Ethernet"));
```

## Queues and traffic control on hosts

A host device sends one frame at a time; the frames handed to it meanwhile wait
in its transmit queue, a `DropTailQueue<Packet>` of 100 packets by default.

Like `PointToPointHelper` and `CsmaHelper`, `SwitchedEthernetHelper` enables
flow control on the host devices: when the transmit queue is full, the device
stops the ns-3 traffic control layer, and the packets wait in the queue disc of
the device, which decides what is sent next. `Ipv4AddressHelper` installs
`FqCoDelQueueDisc` on each host device; choose another one with
`TrafficControlHelper` before assigning the addresses:

```cpp
SwitchedEthernetHelper eth;
eth.SetQueue("ns3::DropTailQueue<Packet>", "MaxSize", StringValue("5p"));
NetDeviceContainer hostDevs = eth.Install(sw, terminals);

InternetStackHelper internet;
internet.Install(terminals);
TrafficControlHelper tch;
tch.SetRootQueueDisc("ns3::PfifoFastQueueDisc");
tch.Install(hostDevs);
Ipv4AddressHelper ipv4;
ipv4.SetBase("10.1.1.0", "255.255.255.0");
ipv4.Assign(hostDevs);
```

A queue disc can only schedule packets that wait in it, so a small device queue
leaves it more to do. `eth.DisableFlowControl()` turns flow control off: no
queue disc is then installed by default, and an installed one passes every
packet on at once.
