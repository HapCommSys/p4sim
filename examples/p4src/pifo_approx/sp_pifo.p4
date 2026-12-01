// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// SP-PIFO (Alcoz et al., NSDI 2020): a PIFO approximated with the 8 strict-priority
// queues that an output port already has (ns3::P4StrictPriorityScheduler, the
// default), in the ingress. Each queue has a bound, the rank of the last packet it
// took.
// - Push-up: a packet goes into the lowest-priority queue whose bound is at most
//   its rank, and that bound becomes the packet's rank.
// - Push-down: a packet with a rank below every bound goes into the highest-
//   priority queue, and all bounds drop by the difference.
// The bounds grow from priority 7 (served first) to priority 0 and follow the
// ranks that arrive. A packet that leaves while a smaller rank waits in a lower-
// priority queue is an inversion that a PIFO would not make; a push-down is the
// sign of one. Used by las.p4 and edf.p4: apply SpPifo once the rank and the
// egress port are known.

#ifndef SP_PIFO_P4
#define SP_PIFO_P4

const bit<32> SP_PIFO_PORTS = 16;

// Per port: the bounds of priority 7, 6, ..., 0, at index port * 8 + 0 ... 7.
// They never decrease from priority 7 to 0 (push-up keeps that order, push-down
// moves all of them alike), so a push-down cannot take a bound below 0.
register<bit<64>>(SP_PIFO_PORTS * 8) sp_pifo_bounds;
register<bit<32>>(SP_PIFO_PORTS) sp_pifo_push_downs; // per port

// Push-up into the queue of priority 7 - i, if the rank is at least its bound
#define SP_PIFO_PUSH_UP(i, b)                     \
    if (rank >= b) {                              \
        std.priority = 7 - i;                     \
        sp_pifo_bounds.write(base + i, rank);     \
    }

control SpPifo(in bit<64> rank, inout standard_metadata_t std) {
    apply {
        bit<32> port = (bit<32>) std.egress_spec;
        if (port >= SP_PIFO_PORTS) {
            return; // a dropped packet (port 511), or a port without bounds
        }
        bit<32> base = port * 8;
        bit<64> b0; bit<64> b1; bit<64> b2; bit<64> b3;
        bit<64> b4; bit<64> b5; bit<64> b6; bit<64> b7;
        sp_pifo_bounds.read(b0, base);
        sp_pifo_bounds.read(b1, base + 1);
        sp_pifo_bounds.read(b2, base + 2);
        sp_pifo_bounds.read(b3, base + 3);
        sp_pifo_bounds.read(b4, base + 4);
        sp_pifo_bounds.read(b5, base + 5);
        sp_pifo_bounds.read(b6, base + 6);
        sp_pifo_bounds.read(b7, base + 7);
        // From the lowest priority up
        SP_PIFO_PUSH_UP(7, b7)
        else SP_PIFO_PUSH_UP(6, b6)
        else SP_PIFO_PUSH_UP(5, b5)
        else SP_PIFO_PUSH_UP(4, b4)
        else SP_PIFO_PUSH_UP(3, b3)
        else SP_PIFO_PUSH_UP(2, b2)
        else SP_PIFO_PUSH_UP(1, b1)
        else SP_PIFO_PUSH_UP(0, b0)
        else {
            // Push-down: below every bound
            bit<64> cost = b0 - rank;
            std.priority = 7;
            sp_pifo_bounds.write(base, rank);
            sp_pifo_bounds.write(base + 1, b1 - cost);
            sp_pifo_bounds.write(base + 2, b2 - cost);
            sp_pifo_bounds.write(base + 3, b3 - cost);
            sp_pifo_bounds.write(base + 4, b4 - cost);
            sp_pifo_bounds.write(base + 5, b5 - cost);
            sp_pifo_bounds.write(base + 6, b6 - cost);
            sp_pifo_bounds.write(base + 7, b7 - cost);
            bit<32> n;
            sp_pifo_push_downs.read(n, port);
            sp_pifo_push_downs.write(port, n + 1);
        }
    }
}

#endif
