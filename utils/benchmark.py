#!/usr/bin/env python3
# Copyright (c) 2026 TU Dresden
#
# SPDX-License-Identifier: Apache-2.0
"""Run the P4sim benchmark (examples/p4-benchmark.cc) and print the medians.

Run it from the top folder of ns-3, after ./ns3 build:

    python3 contrib/p4sim/utils/benchmark.py                  # one switch and fat trees
    python3 contrib/p4sim/utils/benchmark.py --quick          # a short check
    python3 contrib/p4sim/utils/benchmark.py --sets fattree --k 4 8 16

Each configuration runs --repeat times (default 3); the table shows the median of
each column. doc/performance.md explains the measurements and gives results.
"""

import argparse
import csv
import statistics
import subprocess
import sys

# (column title, RESULT key, format)
COLUMNS = [
    ("rx pkt/s", "rx_pps", "{:,.0f}"),
    ("switch frames/s", "frames_pps", "{:,.0f}"),
    ("sim/wall", "sim_wall", "{:.4f}"),
    ("events/pkt", "events_per_pkt", "{:.1f}"),
    ("init s", "init_s", "{:.2f}"),
    ("traffic s", "run_s", "{:.2f}"),
    ("CPU/wall", "cpu_share", "{:.2f}"),
    ("RSS MB", "rss_mb", "{:.0f}"),
    ("peak MB", "peak_mb", "{:.0f}"),
]


def configurations(args):
    """Yield (name, arguments of p4-benchmark) for the selected sets"""
    if "switch" in args.sets:
        for frame in (64, 1518):
            for ports in ("eth", "bridge", "ns3"):
                yield (
                    f"1 switch, {ports}, {frame} B",
                    f"--ports={ports} --frameSize={frame} --packets={args.packets}",
                )
    if "hosts" in args.sets:
        for hosts in (2, 4, 8, 16):
            yield (
                f"1 switch, eth, {hosts} hosts, 64 B",
                f"--hosts={hosts} --frameSize=64 --packets={args.packets * 2 // hosts}",
            )
    if "fattree" in args.sets:
        for k in args.k:
            for ports in ("eth", "bridge"):
                yield (
                    f"fat tree k={k}, {ports}",
                    f"--topo=fattree --k={k} --ports={ports} --frameSize=1518 "
                    f"--load={args.fattree_load} --packets={args.fattree_packets}",
                )


def run(ns3, arguments, timeout):
    """Run p4-benchmark once; return (exit code, RESULT fields)"""
    command = [ns3, "run", "--no-build", "p4-benchmark " + arguments]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    fields = {}
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT "):
            for item in line.split()[1:]:
                key, _, value = item.partition("=")
                fields[key] = value
    if fields:
        received = float(fields["received"])
        fields["events_per_pkt"] = float(fields["events"]) / received if received else 0
        # below 1: the process waited for a CPU (other load on the machine)
        fields["cpu_share"] = float(fields["cpu_s"]) / float(fields["run_s"])
    else:
        sys.stderr.write(proc.stdout[-2000:] + proc.stderr[-2000:])
    return proc.returncode, fields


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sets", nargs="+", default=["switch", "fattree"],
                        choices=["switch", "hosts", "fattree"])
    parser.add_argument("--packets", type=int, default=200000,
                        help="packets of the one flow of one switch (default 200000)")
    parser.add_argument("--k", type=int, nargs="+", default=[4, 8],
                        help="fat trees to run (default 4 8)")
    parser.add_argument("--fattree-packets", type=int, default=2000,
                        help="packets per flow in the fat trees (default 2000)")
    parser.add_argument("--fattree-load", type=float, default=0.1,
                        help="load per flow in the fat trees (default 0.1)")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--quick", action="store_true",
                        help="one run each, few packets, k=4 only")
    parser.add_argument("--ns3", default="./ns3", help="the ns3 script (default ./ns3)")
    parser.add_argument("--csv", help="also write every run to this CSV file")
    parser.add_argument("--timeout", type=int, default=3600)
    parser.add_argument("--extra", default="",
                        help="more arguments for every run, e.g. "
                             "--extra=--ns3::P4SwitchNetDevice::FlowTableLoader=Cli")
    args = parser.parse_args()
    if args.quick:
        args.repeat, args.packets, args.k, args.fattree_packets = 1, 10000, [4], 200

    # The repetitions take turns, so that a change of the load on the machine
    # affects all configurations alike
    configs = [(name, f"{arguments} {args.extra}".strip())
               for name, arguments in configurations(args)]
    results = {name: [] for name, _ in configs}
    exits = {name: [] for name, _ in configs}
    runs = []
    for i in range(args.repeat):
        for name, arguments in configs:
            code, fields = run(args.ns3, arguments, args.timeout)
            exits[name].append(code)
            print(f"{name} [{i + 1}/{args.repeat}]: exit {code}, "
                  f"{fields.get('rx_pps', '?')} rx pkt/s", file=sys.stderr, flush=True)
            if fields:
                fields["name"] = name
                fields["exit"] = code
                runs.append(fields)
                results[name].append(fields)
    rows = []
    for name, _ in configs:
        row = {"name": name, "ok": all(code == 0 for code in exits[name])}
        for _, key, _ in COLUMNS:
            values = [float(r[key]) for r in results[name]]
            row[key] = statistics.median(values) if values else float("nan")
        rows.append(row)

    titles = ["configuration"] + [title for title, _, _ in COLUMNS]
    print("| " + " | ".join(titles) + " |")
    print("|" + "|".join("---" if i == 0 else "--:" for i in range(len(titles))) + "|")
    for row in rows:
        cells = [row["name"] + ("" if row["ok"] else " (FAIL)")]
        cells += [fmt.format(row[key]) for _, key, fmt in COLUMNS]
        print("| " + " | ".join(cells) + " |")

    if args.csv and runs:
        keys = sorted({key for r in runs for key in r})
        with open(args.csv, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerows(runs)
    return 0 if all(row["ok"] for row in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
