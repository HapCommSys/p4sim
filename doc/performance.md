# Performance and scale

How fast P4sim forwards packets, how run time and memory grow with the network,
where the time goes, and which build options matter. Measured in November 2026
on P4sim `main` (19f280c) with the benchmark [`examples/p4-benchmark.cc`](../examples/p4-benchmark.cc).
The start-up with flow tables loaded in the process (`FlowTableLoader` `Auto`,
the default since then) was measured later on the same machine, against the
runtime CLI (`FlowTableLoader` `Cli`) in the same build.

## Summary

- **One switch** forwards about **45,000 packets per wall-clock second** in the
  default build with BMv2 as released, both hosts included: 100,000 CPU cycles per
  packet, the same for 64-byte and 1518-byte frames. With an ns-3
  `BridgeNetDevice` and CSMA links in its place the same network runs at 100,000
  packets/s (44,000 cycles): the P4 switch costs about 55,000 cycles, 12 µs, per
  packet. At 10 Gbps line rate the simulation runs at 1/320 of real time with
  64-byte frames, 1/20 with 1518-byte frames.
- **Scale.** Fat trees forward 64,000 switch frames per second with k=4 (20
  switches), 28,000 with k=8 (80 switches) and 20,000 with k=16 (320 switches,
  1024 hosts). The instructions per hop stay the same; the CPU waits for memory
  longer, as the state of more switches no longer fits in the caches. Memory: 0.9
  to 1.5 MB per switch, 484 MB for k=16. Starting the switches takes 0.08 s, 0.4 s
  and 3.9 s, as P4sim loads the flow tables in the process; the Python runtime CLI
  that loaded them before took 1.8 s, 12 s and 228 s. k=16 fits in the usual
  1024 file descriptors.
- **Where the time goes** (default build): BMv2 39 % with one switch and 73 % in a
  fat tree; 9 to 11 % of the time (a quarter to 40 % of the instructions) builds
  BMv2 log messages that are never printed. The hosts' UDP/IP stacks take 36 %
  with one switch, P4sim's device, channel and queues 16 to 20 %.
- **BMv2 log patch.** The `Dockerfile` and `install.sh` now build BMv2 with
  [patches/bmv2-log-level-check.patch](../patches/bmv2-log-level-check.patch),
  which makes its log macros check the level before they build their message: in
  the default build one switch and k=8 run 1.4 times and k=4 1.5 to 1.7 times as
  fast, and `BmLogLevel` logs the same lines as before. It saves the same
  instructions as `--disable-logging-macros`. The other tables on this page were
  measured without it.
- **Build options.** BMv2 is already built with `-O2` (the TODO item was
  outdated). ns-3's `optimized` profile makes one switch 1.7 times as fast (76,600
  packets/s) but a fat tree only 1.1 to 1.2 times, as BMv2 dominates there;
  BMv2's `--disable-logging-macros` adds 1.3 to 1.8 times. Together: one switch
  2.4 times, k=4 2.2 times, k=8 1.4 times as fast. Each costs a feature, so
  neither is a good default; the log patch gives the gain of
  `--disable-logging-macros` without its cost. `-O3` for BMv2 changes nothing.

## How long will my simulation take?

A rough estimate before a long run:

```text
wall time ≈ start-up + packets sent × switch hops per packet × time per hop
```

- **Time per hop**, on the machine below: 22 µs for one switch with its two hosts
  (45,000 packets/s); in a fat tree 16 µs with k=4, 35 µs with k=8 and 51 µs with
  k=16, the hosts' share included. The frame size hardly matters: a full 10 Gbps
  link costs about 16 times as much wall time with 64-byte frames as with
  1518-byte frames, because it carries 16 times as many packets.
- **Start-up**: about 4 ms per switch, plus 3 µs per flow-table entry, with the
  flow tables loaded in the process (the default). A flow table that only the
  runtime CLI can run, or `FlowTableLoader` `Cli`, costs about 85 ms per switch
  plus 0.2 ms per entry.
- **Your machine will differ.** Measure the time per hop on it in a minute:

  ```bash
  ./ns3 run "p4-benchmark --packets=20000"
  ./ns3 run "p4-benchmark --topo=fattree --k=4 --frameSize=1518 --load=0.1 --packets=500"
  ```

  The time per hop is 1 / the "received packets per wall-clock second" of the
  first run (one switch) or 1 / the "switch frames per wall-clock second" of the
  second (a fat tree).
- **What carries over to other machines.** The simulation runs on one CPU core,
  so the speed of a single core sets the pace; large networks also depend on the
  CPU cache (the cycles per hop double from k=4 to k=8). Memory rarely limits
  (about 1 MB per switch), nor do open files: a switch keeps 3 open, so about 330
  switches fit under the usual `ulimit -n` of 1024 (8 per switch, about 120
  switches, once the runtime CLI has run on them). The ratios hold roughly
  everywhere: a P4 switch costs about twice an ns-3 bridge, and CSMA bridge ports
  about 30 % more than switched-Ethernet ports.

## Method

| | |
|---|---|
| Machine | AMD Ryzen 7 PRO 7840U (8 cores, 16 threads, 16 MB L3), WSL2 on Windows 11, 16 vCPUs, 14 GB |
| Container | `p4sim:ci-339` (this repository's `Dockerfile`, Ubuntu 24.04, GCC 13.3), `--cpus=6 --memory=10g` |
| ns-3 | ns-3.39, build profile `default` (`-O2 -g`, `NS_LOG` and `NS_ASSERT` compiled in), unless stated |
| BMv2 | 1.15.8 as released (without the log patch), `./configure --with-thrift` (`-g -O2`, logging macros and event logger on), unless stated |
| Runs | each configuration 3 times, the runs of all configurations taking turns; the tables give the median |

Wall-clock rates depend on the clock of the CPU, and a laptop CPU runs much slower
when other cores are busy: during the measurements another container sometimes
built ns-3, and the same ns-3 bridge ran at 159,000 packets/s at one time and
214,000 at another. The tables below come from runs while the machine was
otherwise idle, except k=16 and the comparison of host counts; the benchmark
checks that its CPU time equals its wall-clock time (column CPU/wall in the
script's output). For the comparison of builds, the
hardware counters (`perf stat`, user space) are more reliable: the instructions
per packet are exact, and the cycles per packet do not depend on the clock.

### The benchmark

`p4-benchmark` builds one of two networks and sends UDP traffic through it:

- `--topo=single`: one switch with the IPv4 forwarding program of
  `p4-v1model-ipv4-forwarding` (`simple_v1model`) and `--hosts` hosts (default 2);
  host i sends to host i + hosts/2.
- `--topo=fattree --k=K`: the k-ary fat tree of `p4-topo-fattree` (5k²/4
  switches, k³/4 hosts, program `fat-tree`, flow tables from
  `BuildFlowtableHelper`); host i sends to host hosts−1−i, which is 5 switches
  away for most pairs.

`--ports` selects the links: `eth` (switched-Ethernet ports, the default of
P4sim 2.0), `bridge` (bridge ports over CSMA) or, for one switch, `ns3` (ns-3's
`BridgeNetDevice`, no P4: the baseline). Each sender sends `--packets` packets in
frames of `--frameSize` bytes (FCS included) at `--load` times the Ethernet
packet rate of its 10 Gbps link (preamble and gap included; 1.0 saturates the
link: 14.88 million 64-byte frames per second). One packet per flow before the
traffic resolves ARP. The program measures three phases:

| Phase | What |
|---|---|
| build | creating nodes, devices and flow table files, before `Simulator::Run()` |
| init | from `Run()` to the first packet: the switches load their P4 program and flow table |
| traffic | from the first packet to the end, with its CPU time and the events executed |

It prints them with the packets per second, the ratio of simulated to wall-clock
time and the memory, and a line `RESULT key=value ...` for scripts.
[`utils/benchmark.py`](../utils/benchmark.py) runs the configurations of this page
and prints the tables:

```bash
python3 contrib/p4sim/utils/benchmark.py            # one switch, fat trees k=4 and 8 (about 15 min)
python3 contrib/p4sim/utils/benchmark.py --quick    # one run each, short
python3 contrib/p4sim/utils/benchmark.py --sets fattree \
    --extra=--ns3::P4SwitchNetDevice::FlowTableLoader=Cli   # flow tables in the runtime CLI
./ns3 run "p4-benchmark --topo=fattree --k=8 --ports=bridge --load=0.1 --packets=2000"
```

`test/examples-to-run.py` runs two short variants as tests.

## One switch

Saturating traffic (load 1.0), one flow of 200,000 packets, default build:

| Ports | Frame | Packets/s (wall clock) | Simulated / wall-clock time | Events per packet |
|---|--:|--:|--:|--:|
| switched Ethernet | 64 B | 45,300 | 0.0031 | 9 |
| switched Ethernet | 1518 B | 41,400 | 0.051 | 9 |
| bridge (CSMA) | 64 B | 34,800 | 0.0024 | 12 |
| bridge (CSMA) | 1518 B | 34,200 | 0.042 | 12 |
| ns-3 bridge, no P4 | 64 B | 100,400 | 0.0068 | 11 |
| ns-3 bridge, no P4 | 1518 B | 99,900 | 0.123 | 11 |

- The cost is per packet; the frame size hardly matters. The ratio of simulated
  to wall-clock time is the packet rate of the simulation over the packet rate of
  the link: at 1 Gbps it is 10 times higher.
- Bridge ports cost 30 % more than switched-Ethernet ports: three more events per
  packet, for the CSMA devices and their queues.
- More hosts and flows on one switch do not make a packet dearer: with 2, 4, 8
  and 16 hosts (64-byte frames) the switch forwarded 46,000, 52,800, 56,100 and
  56,600 packets/s.
- Resident memory: 34 MB, of which 31 MB are the process without a switch.

CSMA is half duplex and holds the channel while a frame propagates: with a link
delay of 1 µs the hosts' CSMA links lost packets even at half the packet rate, so
the benchmark uses 10 ns. Use switched-Ethernet ports for fast links.

## Fat trees

Each sender sends 2000 frames of 1518 bytes at load 0.1, so that no queue builds
up (k=16: 200 frames). Default build:

| k | Switches | Hosts | Ports | Switch frames/s | µs per hop | Init | Init, CLI | Traffic | Memory |
|--:|--:|--:|---|--:|--:|--:|--:|--:|--:|
| 4 | 20 | 16 | switched Ethernet | 64,100 | 15.6 | 0.08 s | 1.8 s | 1.3 s | 45 MB |
| 4 | 20 | 16 | bridge (CSMA) | 50,900 | 19.6 | 0.07 s | 1.7 s | 1.6 s | 45 MB |
| 8 | 80 | 128 | switched Ethernet | 28,300 | 35.3 | 0.39 s | 12.1 s | 22.6 s | 95 MB |
| 8 | 80 | 128 | bridge (CSMA) | 24,000 | 41.7 | 0.33 s | 11.8 s | 26.7 s | 98 MB |
| 16 | 320 | 1024 | switched Ethernet | 19,700 | 50.8 | 3.9 s | 228 s | 26.0 s | 484 MB |

"µs per hop" is the wall-clock time per frame that a switch sends, the hosts'
share included (a packet passes 5 switches and 2 hosts). k=16 ran once. "Init"
loads the flow tables in the process, "Init, CLI" in the Python runtime CLI
(`FlowTableLoader` `Cli`, measured on 19f280c); the memory is that with the flow
tables in the process, 3 to 25 MB less than with the CLI (48, 102 and 509 MB),
which starts a Thrift server per switch. The flow tables do not change the
traffic phase: in the later runs, on a machine that another container kept
busy, both loaders gave the same traffic times within the noise (k=4: 2.84 s
and 2.84 s, k=8: 29.7 s and 25.8 s, k=16: 36.0 s and 33.9 s).

- **The time per hop grows with the network.** The instructions per hop are the
  same for k=4 and k=8 (168,000), but the cycles per hop double, from 77,000 to
  151,000 (`perf stat`): the state of 80 BMv2 switches (PHVs, tables, the maps
  that find fields by name) no longer fits in the caches, and each hop goes to
  another switch.
- **Init** loads the P4 program and the flow table of each switch. P4sim runs the
  flow table in the process, as BMv2's runtime CLI would (`P4FlowTableLoader`):
  about 4 ms per switch plus 3 µs per entry. A k=8 switch has 387 entries, a k=16
  switch 3075; k=16 starts in 3.9 s. With `FlowTableLoader` `Cli` (and for a flow
  table with a command that only the CLI runs), P4sim runs BMv2's
  `simple_switch_CLI`, a Python program, once per switch: about 85 ms plus 0.2 ms
  per entry, and k=16 spent 228 s starting and 26 s forwarding. Measured
  side by side in the same build (median of 3 runs, k=16 once, on the busy
  machine): one switch 0.103 s → 0.004 s, k=4 2.37 s → 0.079 s, k=8 15.0 s →
  0.39 s, k=16 246 s → 4.8 s.
- **Memory** grows by 0.9 MB per switch for k=4 and k=8 and by 1.5 MB for k=16,
  whose tables are 8 times larger.
- **File descriptors.** Each switch keeps 3 open and one thread. A switch whose
  Thrift server runs (`StartThriftServer`, `FlowTableLoader` `Cli`, or a flow
  table that needs the CLI) keeps 8, with the sockets of the server, and two
  threads. With the usual limit of 1024 descriptors (`ulimit -n`), a simulation
  has room for about 330 switches, or about 120 with the CLI: k=16 runs within
  the limit, but stops with "Too many open files" with the CLI unless the limit
  is raised (`ulimit -n 65536`).

## Where the time goes

`perf record --call-graph dwarf` over the traffic phase, default build. Time in
the C and C++ libraries (`malloc`, `memcpy`, `std::string`, ...) and in ns-3's
`Packet`, `Buffer` and `Simulator` is charged to the component that called them.

| Component | One switch, 64 B | Fat tree k=4 |
|---|--:|--:|
| BMv2: parser, tables, actions, deparser, PHV (GMP for the field values) | 26 % | 57 % |
| BMv2: log messages built while the log is off | 9 % | 11 % |
| BMv2 and P4sim: PHV fields and P4 objects looked up by name | 3 % | 4 % |
| P4sim: switch device, switched-Ethernet channel, queues, packet conversion | 20 % | 16 % |
| hosts: UDP/IP, queue disc (FqCoDel), host NIC, applications | 36 % | 10 % |
| ns-3 event loop | 3 % | 0.3 % |
| runtime CLI (Python, at the start) | 3 % | – |

- **BMv2's log messages.** BMv2's macros `BMLOG_DEBUG_PKT` and `BMLOG_TRACE_PKT`
  build their arguments, among them the packet's ID as a string
  (`Packet::get_unique_id()`) and hex dumps of table keys, before the logger
  checks the level. With `BmLogLevel` off (the default) every packet still pays
  for them: 9 to 11 % of the time, and 28 % (one switch) to 43 % (fat tree) of the
  instructions of the optimized build (next section). P4sim's log patch for BMv2
  makes the macros check the level first ([Build options](#build-options)).
- **Fields by name.** P4sim's v1model core read and wrote about ten
  `standard_metadata` and intrinsic fields per packet with
  `phv->get_field("standard_metadata.egress_spec")` and found its parser,
  pipelines and deparser by name (`get_pipeline("ingress")`): each a string hash
  and a map lookup, and in a large network a cache miss. It now finds them once
  per program (December 2026), and keeps for each field its header and offset in
  the PHV. CPU time of the traffic, the median of three to five runs taking
  turns with the version before, the same traffic: one switch (200,000 packets)
  4.10 s → 3.85 s (6.6 %), a k=4 fat tree 2.75 s → 2.45 s (12 %), k=8
  2.79 s → 2.44 s (14 %): more than the 3 to 4 % of the profile, as the large
  networks also lose cache misses. The PSA, PNA and pipeline cores still look
  them up by name.
- **P4sim's glue** has no single hot spot: the largest items are the
  switched-Ethernet channel (4 %), the egress dequeue (1 %), `Receive()` (1 %)
  and `ConvertToBmPacket()` (1 to 2 %), which allocates and copies each frame
  twice.
- **ns-3's logging** costs 4 % in the default build: every `NS_LOG_*` statement
  checks whether its component is enabled, even when none is.
- BMv2's event logger (`BMELOG`), which the `tofino-like` target profile needs,
  takes no measurable time.

With ns-3's optimized profile, BMv2 takes 50 % (one switch) and 76 % (fat tree),
its log messages 12 % and 15 %.

## Build options

### What the builds use today

| Build | BMv2 | ns-3 |
|---|---|---|
| `Dockerfile` | `./configure --with-thrift`: autoconf's default `-g -O2` (checked in the `Makefile` that configure writes), logging macros and event logger on; `make install-strip`; the log patch | profile `default`: `-O2 -g`, `NS_LOG` and `NS_ASSERT` on |
| `install.sh` | `-O2 -g0`, logging macros and event logger on; the log patch | profile `default` |

So BMv2 has been built with optimisation all along; the TODO item "Build BMv2 with
optimisation (-O2)" was outdated.

### Measured

Hardware counters per packet (one switch, switched Ethernet, 64-byte frames) and
per hop (fat trees), from the difference between a run with many packets and one
with a single packet; wall clock as in the tables above, on an idle machine.

| Build | ns-3 profile | BMv2 | Instructions: 1 switch / k=4 / k=8 | Cycles: 1 switch / k=4 / k=8 | 1 switch, packets/s |
|---|---|---|--:|--:|--:|
| A (today) | default | `-O2` | 186,000 / 168,000 / 169,000 | 99,500 / 76,800 / 151,000 | 45,300 |
| B | optimized | `-O2` | 149,000 / 155,000 / 156,000 | 58,500 / 62,100 / 139,000 | 76,600 |
| C | optimized | `-O2`, `--disable-logging-macros` | 107,000 / 89,000 / 91,000 | – | 106,500 |
| D | optimized | `-O3`, `--disable-logging-macros` | 107,000 / 89,000 / 91,000 | 42,300 / 34,200 / 109,000 | 112,100 |
| E | default | `-O2`, log patch | 143,000 / 102,000 / 104,000 | 70,300 / 41,500 / 117,000 | 63,600 |

C's cycles are missing: another container was building while they were counted.
E was measured later, next to A again: A's instructions were the same, its cycles
101,000 / 72,000 / 164,000 (k=8's cycles vary most with the other load on the
machine).
The ns-3 bridge without P4: 89,000 instructions and 44,000 cycles per packet in
the default profile, 48,000 and 21,000 in the optimized one (218,000 packets/s).

- ns-3's optimized profile (`-O3 -march=native`, no `NS_LOG`, no `NS_ASSERT`)
  saves 20 % of the instructions with one switch and 8 % per hop in a fat tree.
  The cycles fall more: 1.7 times fewer with one switch, where the hosts' stacks
  and P4sim's glue (ns-3 code) take half the time, but only 1.24 times (k=4) and
  1.09 times (k=8) per hop in a fat tree, where BMv2 dominates. Wall clock: one
  switch 45,300 → 76,600 packets/s, k=4 64,100 → 76,300 and k=8 28,300 → 34,800
  switch frames/s.
- BMv2's `--disable-logging-macros` saves another 28 % of the instructions with
  one switch and 43 % per hop in a fat tree; the cycles (D against B) fall 1.4
  times (one switch), 1.8 times (k=4) and 1.3 times (k=8).
- Together (D against A): one switch 2.4 times as fast (cycles 99,500 → 42,300),
  k=4 2.2 times (76,800 → 34,200), k=8 1.4 times (151,000 → 109,000): at k=8 the
  cache misses remain.
- The log patch (E against A, measured one after the other) saves 23 % of the
  instructions with one switch and 39 to 40 % per hop in a fat tree: 42,400,
  66,300 and 65,100, as many as `--disable-logging-macros` saves (B against C:
  42,000, 66,000 and 65,000; BMv2 is built the same for both ns-3 profiles). The
  cycles fall 1.44 times (one switch), 1.73 times (k=4) and 1.40 times (k=8).
  Wall clock, the runs with and without the patch taking turns: one switch 44,800
  → 63,600 packets/s, k=4 69,500 → 106,500 and k=8 31,700 → 45,100 switch
  frames/s (1.42, 1.53 and 1.42 times). The BMv2 log at `debug` and `trace` is
  the same, line for line (time stamps and thread IDs aside; two examples and two
  test suites), and `off` writes none either way.
- BMv2 `-O3` instead of `-O2` (D against C): the same instructions, and the
  wall-clock rates within the noise (106,500 and 112,100). No gain worth a change.
- BMv2's `--disable-elogger` was not measured: the profile shows no time in the
  event logger, and the option breaks a P4sim feature (below).

### What the options break

| Option | Effect on P4sim |
|---|---|
| ns-3 `--build-profile=optimized` | `NS_LOG` and `NS_ASSERT` compiled out: `LogComponentEnable()` and `NS_LOG=...` print nothing, and failed asserts go unnoticed. `-march=native`: the build runs only on CPUs like the one it was built on, so not for an image that others pull; `--build-profile=release` is the same without `-march=native`. 0 warnings in P4sim's code. |
| BMv2 `--disable-logging-macros` | `BmLogLevel` `debug` and `trace` log nothing: the per-packet trace of the pipeline, the way to debug a P4 program ([examples.md](examples.md)), is gone. `info` and above still work. |
| BMv2 `--disable-elogger` | The `tofino-like` target profile stops with an error: its latency model needs BMv2's pipeline events. |
| BMv2 `-O3` | Nothing, and no gain. |
| BMv2 with the log patch | Nothing: `BmLogLevel` logs the same lines. |

The first four are no good default for the image or `install.sh`, which serve
learning and debugging first, so they keep their flags; the log patch costs
nothing, so both apply it.

## Recommendations

Ranked by gain for the cost.

| # | What | Gain (measured) | Cost |
|--:|---|---|---|
| 1 | For long or large runs, configure ns-3 with `--build-profile=optimized` (or `release`) | one switch 1.7 times as fast, fat trees 1.1 to 1.2 times | one configure; no `NS_LOG` output |
| 2 | Make BMv2's log macros check the level before they build their message. Done where `install.sh` and the `Dockerfile` build BMv2 (`patches/bmv2-log-level-check.patch`); upstream proposal pending | the effect of `--disable-logging-macros` without losing `BmLogLevel`: in the default build 23 to 40 % of the instructions, 1.4 to 1.7 times the speed | a BMv2 rebuild for a BMv2 installed otherwise |
| 3 | Done: flow tables load in the process (`FlowTableLoader` `Auto`, the default) instead of one Python CLI per switch | init of k=16 from 228 s to 3.9 s, k=8 from 12 s to 0.4 s; 3 file descriptors per switch instead of 8 | – |
| 4 | Raise the soft limit of open files to the hard limit when switches start | more than about 330 switches (120 with the runtime CLI) without `ulimit -n` | a few lines |
| 5 | Done for v1model: the core finds the PHV fields and P4 objects it uses once per program | one switch 6.6 %, fat trees 12 % (k=4) and 14 % (k=8) | – |
| 6 | Use switched-Ethernet ports instead of CSMA bridge ports | 25 to 30 % per packet; no CSMA losses at line rate | a choice in the user's script |
| – | BMv2 `-O3`, `--disable-elogger` | none | – |

A BMv2 without the patch (an earlier image or `install.sh`, p4lang/tutorials)
works as before, without the gain of 2: build the image again, or run
`install.sh` again (`BMV2_REBUILD=1` for a BMv2 that it did not build).
doc/TODO.md lists 4 and 5 with their shares.
