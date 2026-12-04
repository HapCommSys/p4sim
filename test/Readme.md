# P4sim tests

## Run

From the ns-3 root, with `./ns3 configure --enable-tests --enable-examples`:

```bash
./test.py -s p4sim                               # one suite
./ns3 run "test-runner --suite=p4sim --verbose"  # one suite, with each test case
./ns3 run p4-basic-example                       # one example
contrib/p4sim/test/run-tests.sh                  # every suite and example, with a summary
```

No environment variable is needed, and suites can run in parallel.

## Suites

24 suites, 291 test cases (289 with a BMv2 without
[`patches/bmv2-meter-clock.patch`](../patches/bmv2-meter-clock.patch), see
`p4-packet`). The first seven do not need BMv2.

| Suite | Checks |
|---|---|
| `format-utils` | string and number conversion helpers |
| `p4-topology-reader` | reading a topology file |
| `p4-p2p-channel` | the P4 point-to-point channel; short frames on a 100 Gbps link keep the exact line rate |
| `channel-state-test-suite` | the states of the switched-Ethernet channel |
| `switched-ethernet-host` | the transmit queue of a host device; short frames keep the exact line rate on 100 and 400 Gbps links and at the default rate, 10 Gbps |
| `p4-queue` | egress queue: capacity, rate, FIFO, per-port rate, priorities |
| `p4-traffic-manager` | the VOQ + fabric traffic manager |
| `p4sim` | v1model, PSA and PNA load their program; Thrift ports; `BmLogLevel` and its default, `off`; errors in a flow table are printed with file and line; a switch runs commands again during the simulation; the deprecated `ChannelType` and `EnableTracing` are still accepted |
| `p4-packet` | frames sent into a switch and the frames that leave it, on v1model, PNA, PSA and the pipeline core; a frame from a host on a switched-Ethernet port enters on that port; the PSA and PNA externs `Counter`, `Meter`, `Hash` and `InternetChecksum`, and `Random`, which p4c compiles into v1model's `random()`; `random()` follows ns-3's seed and run, with an engine per switch; a direct meter counts simulation time on v1model and the pipeline core (only with a BMv2 that has `patches/bmv2-meter-clock.patch`), and a switch warns once per direct meter if it counts wall-clock time (also after a program swap); v1model gives the program the ingress and egress timestamps and the parser error (`PacketTooShort`, `NoError`); the pipeline core's resubmit, recirculation, clones (also to a multicast group), multicast and LAG multicast, and its limit of passes for a program that resubmits or clones without end; v1model and PSA drop a frame that goes back into the pipeline (resubmit, recirculation, an egress clone that the egress drops) more than 4096 times at one point in time, with one warning per switch (also on the VOQ path), and each frame on its own; a frame whose passes take time (`PipelineDelay`, `SwitchRate`) goes back more often and still leaves |
| `p4-externs` | a meter extern of a PSA or PNA program counts simulation time (rates set by `psa_switch_CLI` or `P4RuntimeApi`); `P4RuntimeApi` reads, writes and resets a PSA counter extern and sets, reads and unsets meter rates, by index and for the whole array |
| `p4-controller` | `P4Controller`, read back from the switch: flow entries on v1model, PSA, PNA and the pipeline core, action profiles and a meter array on v1model (the rates read through `P4Controller` too), mirroring sessions on v1model and PSA; `P4RuntimeApi` with a null output argument fails; the mirroring, queue and time commands of `simple_switch_CLI` and `psa_switch_CLI`; `StartThriftServer` with a flow table loaded in the process; the Thrift port of a destroyed switch answers with an error |
| `p4-flow-table-loader` | the in-process flow-table loader against the runtime CLI: a flow table goes into two switches, one each way, and everything its commands can change (entries with key, priority, timeout, action and data, direct counters and meters, default entries, multicast groups, nodes and LAGs, mirroring sessions, queue depths and rates, registers, counters, meters) and the errors printed must be the same. [`p4src/flow_table/flowtable_v1model.txt`](p4src/flow_table/flowtable_v1model.txt) holds every command, match kind (exact, lpm, ternary, optional, range) and value format, and the CLI's errors; also a `valid` key (in a program the test generates), PSA, its externs, PNA and the pipeline core; a file with a command that only the CLI runs, or a value that ends the CLI, goes to the CLI as a whole; `reset_state` on v1model and the pipeline core clears what a flow table set, also the multicast groups |
| `p4-digest` | every `digest()` gives one record to the `Digest` trace, with the fields of its learn list, when the ingress processes the frame (v1model, pipeline core); after a program swap the records follow the new program; L2 learning with `P4Controller`'s digest callback: learned hosts are no longer flooded; a destroyed controller gets no digests, and each switch is registered once |
| `p4-config-swap` | `EnableSwap`: an idle switch swaps its program at once, a busy one when its last packet has left; frames that arrive meanwhile wait and use the new program (v1model through `P4Controller` and `simple_switch_CLI`, PSA; also with frames in the transfer buffer); without `EnableSwap` the program stays |
| `p4-egress` | a congested switched-Ethernet port sends back to back at its line rate; a switch with a full egress queue, or one whose port just refused a frame, can be destroyed |
| `p4-switch-rate` | `SwitchRate` limits the whole pipeline, 0 means no limit, a full input buffer drops |
| `p4-pipeline-delay` | `PipelineDelay` delays every packet by the same time without lowering the throughput (default egress path, VOQ, PSA, PNA, pipeline core, with `SwitchRate`, on a congested port), once per pass for recirculated frames and clones, once for a resubmitted frame (v1model and the pipeline core, whose egress clone leaves with its original); a switch with packets in its pipeline can be destroyed |
| `p4-transfer-buffer` | `TransferBufferSize`: a congested port holds that many frames after the egress and still sends back to back (v1model, PSA; default 0); a high-priority frame does not overtake the frames in the buffer; a packet that the egress drops does not free a sending port |
| `p4-queue-scheduler` | `QueueScheduler`: strict priority is the default, also by its name, and counts the drops of its full queues; in PSA, priority 0 goes to queue 7 as in psa_switch with priority queues, which `set_queue_depth` names. `PifoQueues` alone. `P4PifoScheduler`: frames leave by rank, of equal ranks in their order, also with a transfer buffer; `enq_qdepth` and `deq_qdepth` count the PIFO; a full PIFO drops the largest rank or the arriving frame; one rank for all frames gives the same frames at the same times, and the same drops, as a priority queue (also when full), rank 7 − priority the same as strict priority; `RankField` by its name or full name, and the errors for a missing, ambiguous or too wide field (in PSA, the copies of the standard metadata are no fields); the queue commands that do not apply; a program swap finds the new program's rank field. A scheduler's input fields reach it, with the switch's clock and the frame's length, and its output fields the egress (64 bits, fields without a name), in v1model and PSA (after the egress parser). `PifoTreeShape` and `PifoTree` alone: the text of a tree and why a text is none; the ranks that the levels give out, which above the leaf may be another packet's; random operations against a plain reference; one node is a PIFO with tail drop. `P4PifoTreeScheduler`: the order of the reference, `enq_qdepth` and `deq_qdepth` of the leaf and the ranks the levels gave out (`DequeueRankFields`); a full tree and a missing leaf drop; the tree `root` sends the same frames at the same times as `P4PifoScheduler` with tail drop, and runs a program without a leaf field. Shaping: `PifoTree` with times by hand (a held class lets the other pass, an element waits for the one below, a class reference lets out the class's smallest packet, pacing in one node, waiting packets count) and random operations with times against the reference; in the switch (`ShapingFields`), held frames let others pass and leave at their time while the port idles meanwhile, a paced tree `root` spaces its frames, a shaped class with priority leaves at its times, a time at a lower level (`shape1`, also with level 0 unnamed) holds that node's references, and shaping fields without delays change nothing. Token buckets and limits (`NodeRates`, `NodeLimits`): `PifoTree` by hand (a rate spaces a class, a burst lets its bytes out at once and fills again when idle, nested rates do not hold back a sibling, the bucket runs after the program's time, references that passed a bucket wait behind a sibling with priority, limits drop and count, the root's rate shapes the output) and random operations against a plain reference of buckets and limits, where no item leaves before the next dequeue time; in the switch, frames leave at the rate of their bytes, a burst leaves back to back, a limit drops and counts (`GetNodeDrops`), and the root's rate spaces the frames by rank. In PSA, `P4PifoScheduler` and a PIFO tree whose root has a rate send by rank, the tree at the rate of the frames' bytes |
| `p4-bridge-port` | CSMA and point-to-point bridge ports next to a switched-Ethernet port; ports whose device has no `PhyTxEnd`; a port whose device drops frames inside `SendFrom()`; a port whose link is down drops its frames and stays free (also a CSMA device detached from its channel, which asserts in `SendFrom()` on ns-3.49); with and without the VOQ fabric; devices that cannot be bridge ports (`SwitchedEthernetHostDevice`, no `SendFrom()`) are refused |
| `p4-latency` | target profiles ([doc/latency-model.md](../doc/latency-model.md)): Model A's vectors A1-A8 and its warnings; a profile number that does not fit its field is an error; the latency features of a program (also one that extracts into a header union stack) and of a packet; store-and-forward with the tofino-like profile (latency, first and last bit, order); the cut-through scenarios C1-C9 of the reference ASIC, cycle for cycle; learning tables (capacity, replace the oldest, aging, control-plane delay, entries the control plane deletes, clears or resets); the bytes each kind of port puts on the wire around a frame; without a queue, a CSMA bridge port is busy for a frame, its FCS and the channel's delay (v1model, pipeline core), and the first bit of a frame it receives; without a queue, a port is busy for the frame as the egress sends it (a header added or removed, the frame dropped) |
| `p4-pna` | a PNA switch forwards, and drops what its program does not send; its flow table file (`bm_CLI` commands) is loaded; a full output queue drops; a program that calls `recirculate()` or `mirror_packet()` is rejected with a clear message |
| `link-framing` | Ethernet framing (preamble, FCS, padding, interframe gap) on the switched-Ethernet channel and the P4 point-to-point device; between two hosts, through a switch, and when a point-to-point bridge port reports the end of a frame |
| `switched-ethernet-traffic-control` | flow control on host devices: a queue disc schedules the backlog of a host, `FqCoDelQueueDisc` is the default, `DisableFlowControl()` installs none; byte queue limits (`SetQueueLimits()`) keep the backlog in the queue disc even when the device queue has room |

`p4-controller` also needs `simple_switch_CLI` and `psa_switch_CLI`, `p4sim` and
`p4-config-swap` `simple_switch_CLI`, `p4-externs` `psa_switch_CLI`,
`p4-flow-table-loader` all three runtime CLIs.

[`examples-to-run.py`](examples-to-run.py) lists the examples that `test.py` and
`run-tests.sh` run, with their arguments, and that must exit with 0. The examples
check their results: they print `[PASS]` or `[FAIL]` and exit with 1 if a check
fails (`examples/example-check.h`). `test.py --example` takes no arguments, so
`run-tests.sh` runs an entry with arguments with `./ns3 run`.

## Test data

Each P4 program has a directory under [`p4src/`](p4src) with its source, compiled
JSON and, if used, flow table (`flowtable_*.txt`) and topology (`topo.txt`). The
tests never read `examples/p4src`. The JSON is committed, so p4c is not needed; to
regenerate it, run `p4c-bm2-ss` (v1model), `p4c-bm2-psa` or `p4c-bm2-pna` with
`--p4v 16 -o <name>.json <name>.p4`, then run the tests again (another p4c version
can change details such as generated names).

## Packet tests

`p4-packet` runs the `.stf` files in [`p4src/forward`](p4src/forward) on a switch
with three ports, once per architecture: `forward_v1model.p4`, `forward_pna.p4` and
`forward_psa.p4` behave the same, and the pipeline core (`P4SwitchArch` 3) runs
`forward_v1model.p4`. [`p4src/drop`](p4src/drop) checks `mark_to_drop()` in the
ingress and in the egress, on v1model and the pipeline core. [`p4src/priority`](p4src/priority) checks the
priority queues of v1model, [`p4src/resubmit`](p4src/resubmit) and
[`p4src/recirculate`](p4src/recirculate) its resubmit and recirculation,
[`p4src/clone`](p4src/clone) its clones and those of PSA (also to a multicast group), the instance type of a multicast copy and of a resubmitted packet in the egress, [`p4src/primitives`](p4src/primitives)
`digest()`, `hash()` with max 0, `random()` with lo > hi and meters on simulation
time (`meter.stf`; `direct_meter.stf` for a direct meter, with a BMv2 that has
`patches/bmv2-meter-clock.patch`), [`p4src/lag`](p4src/lag) the LAG member that its multicast picks. The
pipeline core runs the resubmit, recirculation, clone and LAG programs of v1model
too; `*_pipeline.stf` expect its frame order (its egress runs right after the
ingress, without queues), and `clone_loop_pipeline.stf` checks that it stops a
program that resubmits or clones without end. [`p4src/bounds`](p4src/bounds) checks register, counter
and meter indices out of bounds and a frame that `truncate()` makes shorter than an Ethernet header, and
[`p4src/externs`](p4src/externs) the externs of PSA and PNA programs
(`externs_pna.p4` has no `Counter`: p4c cannot compile it for BMv2's PNA yet).
[`p4src/loop`](p4src/loop) checks that v1model and PSA drop a frame that goes back
into the pipeline without end (resubmit, recirculation, egress clone), once it has
done so 4096 times at one point in time.
The format is a subset of p4c's STF:

```
# comment
mirroring_add 5 2                             # clones of mirroring session 5 leave port 2
mirroring_add_mc 6 1                          # clones of session 6 go to multicast group 1
mc_set_lag_membership 3 1 2                   # v1model: LAG 3 has the ports 1 and 2
mc_mgrp_create 1                              # multicast group 1
mc_node_create 0 2 | 3                        # node 0 (rid 0): port 2 and LAG 3
mc_node_associate 1 0                         # node 0 is in group 1
meter_set_rates MyIngress.mtr 0 0.001:1 0.002:2   # as in simple_switch_CLI, per microsecond
at 1100                                       # the following frames are sent at 1100 µs
packet 0 0000000000fe 000000000010 0800 ...   # send this frame into port 0
expect 1 000000000011 0000000000fe 0800 ...   # this frame leaves port 1
register MyEgress.egress_frames 0 2           # after the run, this register holds 2
counter IngressImpl.frames 0 1                # after the run, this counter has counted 1 packet
```

Frames are Ethernet frames in hex; spaces are ignored and `*` in `expect` matches
any nibble. A test passes if each port sends exactly the frames expected on it, in
that order. Frames are sent at 1 ms unless an `at` comes before them, so frames
to one port queue up.
To add a case, add an `.stf` file and its name in `p4-packet-test-suite.cc`; a new
program goes in its own directory as `<dir>/<dir>_<arch>.p4`.

## Writing a test

- Find data with `SetDataDir(NS_TEST_SOURCEDIR)` and `CreateDataDirFilename()`.
- Leave `BmLogLevel` at `off` (the default); at `trace` the BMv2 log is written
  for every packet.
- Leave `ThriftPort` at 0. A switch reserves a free port starting at
  `$P4SIM_THRIFT_PORT_BASE` (9090) with a lock on `/tmp/p4sim-thrift-<port>.lock`,
  so parallel runs never share a port.
- Keep tests small: every packet runs through the BMv2 pipeline.
- Call `Simulator::Destroy()` in `DoTeardown()`, which also runs after a failed check.
- A failed `NS_TEST_ASSERT_*` check does not end the test case (the test runner
  continues on failure unless it runs with `--stop-on-failure`): check a size or
  a pointer with an `if` before you use it.
- A P4 JSON that fails to load aborts the process (`NS_FATAL_ERROR`), so it can
  only be tested in a separate process.
