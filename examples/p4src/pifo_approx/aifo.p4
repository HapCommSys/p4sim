// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// AIFO (Yu et al., SIGCOMM 2021): a PIFO approximated with one FIFO per output
// port, by admission control in the ingress. A PIFO that fills up keeps the
// smallest ranks; AIFO decides at arrival which ranks the FIFO still takes.
// - The window holds the ranks of the last 16 packets to the port; the quantile
//   q of a packet is the share of them smaller than its rank.
// - c is the length of the port's queue after the last packet left it, which the
//   egress writes (AifoEgress); C is the queue's capacity (AIFO_CAPACITY, the
//   switch's QueueBufferSize), and k = 1/8 of it takes any packet (bursts).
// - A packet enters if c <= k C, or if q <= (C - c) / ((1 - k) C): the fuller the
//   queue, the smaller the ranks it still takes. Otherwise the ingress drops it.
// All packets go into the queue of priority 0. Used by las.p4 and edf.p4: apply
// Aifo once the rank and the egress port are known, and AifoEgress in the egress.

#ifndef AIFO_P4
#define AIFO_P4

const bit<32> AIFO_PORTS = 16;
const bit<32> AIFO_CAPACITY = 128; // packets

register<bit<64>>(AIFO_PORTS * 16) aifo_window; // per port: 16 ranks
register<bit<32>>(AIFO_PORTS) aifo_next;        // per port: the slot of the next rank
register<bit<32>>(AIFO_PORTS) aifo_queue;       // per port: c
register<bit<32>>(AIFO_PORTS) aifo_drops;       // per port: packets AIFO dropped

// Count slot i of the window if it holds a smaller rank
#define AIFO_COUNT(i)                         \
    aifo_window.read(w, base + i);            \
    if (w < rank) {                           \
        smaller = smaller + 1;                \
    }

control Aifo(in bit<64> rank, inout standard_metadata_t std) {
    apply {
        bit<32> port = (bit<32>) std.egress_spec;
        if (port >= AIFO_PORTS) {
            return; // a dropped packet (port 511), or a port without a window
        }
        bit<32> base = port * 16;
        bit<32> smaller = 0;
        bit<64> w;
        AIFO_COUNT(0)  AIFO_COUNT(1)  AIFO_COUNT(2)  AIFO_COUNT(3)
        AIFO_COUNT(4)  AIFO_COUNT(5)  AIFO_COUNT(6)  AIFO_COUNT(7)
        AIFO_COUNT(8)  AIFO_COUNT(9)  AIFO_COUNT(10) AIFO_COUNT(11)
        AIFO_COUNT(12) AIFO_COUNT(13) AIFO_COUNT(14) AIFO_COUNT(15)
        bit<32> next;
        aifo_next.read(next, port);
        aifo_window.write(base + next, rank);
        aifo_next.write(port, (next + 1) & 15);

        bit<32> c;
        aifo_queue.read(c, port);
        std.priority = 0;
        // q <= (C - c) / ((1 - k) C) with q = smaller / 16 and k = 1/8:
        // smaller * 7 * C <= 128 * (C - c)
        if (c > AIFO_CAPACITY / 8 &&
            (c >= AIFO_CAPACITY || smaller * 7 * AIFO_CAPACITY > 128 * (AIFO_CAPACITY - c))) {
            mark_to_drop(std);
            bit<32> n;
            aifo_drops.read(n, port);
            aifo_drops.write(port, n + 1);
        }
    }
}

control AifoEgress(in standard_metadata_t std) {
    apply {
        if ((bit<32>) std.egress_port < AIFO_PORTS) {
            aifo_queue.write((bit<32>) std.egress_port, (bit<32>) std.deq_qdepth);
        }
    }
}

#endif
