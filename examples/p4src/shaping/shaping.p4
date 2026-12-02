// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Strict priority with a rate limit, with ns3::P4PifoTreeScheduler (example
// p4-pifo-shaping), Tree root(a,b) and ShapingFields shape0. The leaves a and b
// hold the packets of the classes A and B, first come first served (rank1 0).
// - rank0, at the root: the class's priority (flow_class), so the root sends A
//   before B whenever it may.
// - shape0: from when the root may schedule the reference to the packet's
//   class. A class with a rate limit (register shape_cost, written by the
//   example) spaces its references by the lengths of its packets at that rate,
//   so it never leaves faster, not even when the port has nothing else to send.
//   The ingress keeps this time in ns x 1024 (no division at run time); a class
//   that was idle starts again from now, without credit for the idle time.
// - A class may have at most CLASS_LIMIT packets in the queues: the ingress
//   drops more (limit_drops), so that a class that waits does not fill the
//   buffer of the tree, which the classes share. backlog counts them; the
//   egress takes a packet off. QueueBufferSize (128 by default) must hold
//   CLASS_LIMIT packets of each class: a packet that the full tree dropped
//   would stay counted.
// - A packet without a class is dropped: in leaf a without a time, its
//   reference in the root would let one of class A's waiting packets out
//   early (a reference names a node, not a packet).
// The registers count per class, over all ports: the example sends all of a
// class through one port. A program with a class on several ports would index
// them by port and class.

#include <core.p4>
#include <v1model.p4>

const bit<32> CLASS_LIMIT = 32; // packets of a class in the queues

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

struct headers_t {
    ethernet_t ethernet;
    ipv4_t     ipv4;
}

struct metadata_t {
    bit<32> leaf;    // LeafField: the class, a = 0, b = 1
    bit<64> rank0;   // RankFields: the class's priority at the root
    bit<64> rank1;   //   in the class's leaf: 0, first come first served
    bit<64> shape0;  // ShapingFields: from when the root may schedule it (ns)
    bit<1>  counted; // in backlog
}

register<bit<64>>(2) shape_cost;  // per class: ns per byte x 1024 at its rate limit; 0: none
register<bit<64>>(2) shape_next;  // per class: from when its next packet may go, ns x 1024
register<bit<32>>(2) backlog;     // per class: its packets in the queues
register<bit<32>>(2) limit_drops; // per class: packets dropped for CLASS_LIMIT

parser MyParser(packet_in pkt, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t std) {
    state start {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x0800: parse_ipv4;
            default: accept;
        }
    }
    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t std) {
    action drop() {
        mark_to_drop(std);
    }
    action forward(bit<9> port) {
        std.egress_spec = port;
    }
    table ipv4_route {
        key = { hdr.ipv4.dstAddr: exact; }
        actions = { forward; drop; }
        default_action = drop();
        size = 64;
    }

    action set_class(bit<32> cls, bit<64> priority) {
        meta.leaf = cls;
        meta.rank0 = priority;
    }
    table flow_class {
        key = { hdr.ipv4.srcAddr: exact; }
        actions = { set_class; NoAction; }
        default_action = NoAction();
        size = 8;
    }

    apply {
        if (!hdr.ipv4.isValid()) {
            drop();
            return;
        }
        if (!ipv4_route.apply().hit) {
            return; // dropped by the default action
        }
        if (!flow_class.apply().hit) {
            drop();
            return;
        }
        bit<32> n;
        backlog.read(n, meta.leaf);
        if (n >= CLASS_LIMIT) {
            bit<32> d;
            limit_drops.read(d, meta.leaf);
            limit_drops.write(meta.leaf, d + 1);
            drop();
            return;
        }
        backlog.write(meta.leaf, n + 1);
        meta.counted = 1;
        bit<64> cost;
        shape_cost.read(cost, meta.leaf);
        if (cost != 0) {
            bit<64> now = ((bit<64>) std.ingress_global_timestamp) << 10;
            bit<64> next;
            shape_next.read(next, meta.leaf);
            if (next < now) {
                next = now;
            }
            meta.shape0 = (next + 1023) >> 10;
            shape_next.write(meta.leaf, next + (bit<64>) std.packet_length * cost);
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t std) {
    apply {
        if (meta.counted == 1) {
            bit<32> n;
            backlog.read(n, meta.leaf);
            backlog.write(meta.leaf, n - 1);
        }
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.ipv4);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
