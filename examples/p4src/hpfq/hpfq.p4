// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Hierarchical fair queueing (HPFQ) with ns3::P4PifoTreeScheduler (example
// p4-pifo-hpfq), Tree root(a(a1,a2),b): the root shares the port between the
// classes a and b, class a between the flows a1 and a2; b is a leaf with one
// flow. Each node runs start-time fair queueing (STFQ, as stfq.p4) with its own
// virtual time, so the ingress computes the ranks of a packet by level:
// - rank0, at the root: the start time of the packet's class, from the root's
//   virtual time V0 and the finish time of the class's previous packet;
// - rank1, in the class node: the start time of the packet's flow, from the
//   class's virtual time V1[class] and the finish time of the flow's previous
//   packet (b is a leaf at this level and holds the packets of its one flow);
// - rank2, in the leaves a1 and a2, which hold the packets of one flow each:
//   the same start time, so they leave in their order.
// A class or a flow advances its finish time by the packet's length x its cost,
// the reciprocal of its weight (flow_class, from the flow table).
// The virtual time of a node is the rank it gave out last. The packet that
// leaves did not necessarily bring the root's rank that was given out (the root
// holds references to the classes, not packets), so the switch writes the ranks
// that the levels gave out into deq_rank0 and deq_rank1 (DequeueRankFields),
// and the egress takes V0 and V1[class] from them; they only move forward, and
// only for packets of the flow table.
// A flow may run at most MAX_AHEAD ahead of its class's virtual time: the
// ingress drops a packet that would start later, without advancing any finish
// time (see stfq.p4). That also bounds how far a class runs ahead at the root,
// by the flows in it. A bound on the class itself would let its flows take
// turns by who comes first, not by their weights: a faster flow would push a
// slower one out of its share.
// A packet that is not in the flow table goes to leaf 0 with ranks 0 and does
// not move the virtual times.

#include <core.p4>
#include <v1model.p4>

const bit<64> MAX_AHEAD = 30000; // virtual time: bytes x cost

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
    bit<32> leaf;      // LeafField: a1 = 0, a2 = 1, b = 2
    bit<64> rank0;     // RankFields: the class's start time at the root
    bit<64> rank1;     //   the flow's start time in its class
    bit<64> rank2;     //   in the leaves a1 and a2: the same
    bit<32> cls;       // the class: a = 0, b = 1
    bit<64> deq_rank0; // DequeueRankFields: the switch writes them before the egress
    bit<64> deq_rank1;
    bit<1>  matched;   // the packet's flow is in flow_class
}

register<bit<64>>(1) root_vtime;   // V0: the rank the root gave out last
register<bit<64>>(2) class_vtime;  // V1 per class: the rank its node gave out last
register<bit<64>>(2) class_finish; // per class: the finish time of its last packet
register<bit<64>>(8) flow_finish;  // per flow: the finish time of its last packet
register<bit<32>>(8) ahead_drops;  // per flow: packets dropped for MAX_AHEAD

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

    bit<32> flow = 0;
    bit<64> class_cost = 0;
    bit<64> flow_cost = 0;
    action set_flow(bit<32> f, bit<32> leaf, bit<32> cls, bit<64> cc, bit<64> fc) {
        flow = f;
        meta.leaf = leaf;
        meta.cls = cls;
        class_cost = cc;
        flow_cost = fc;
    }
    table flow_class {
        key = { hdr.ipv4.srcAddr: exact; }
        actions = { set_flow; NoAction; }
        default_action = NoAction();
        size = 8;
    }

    apply {
        if (!hdr.ipv4.isValid()) {
            drop();
            return;
        }
        ipv4_route.apply();
        if (!flow_class.apply().hit) {
            return; // leaf 0, ranks 0
        }
        meta.matched = 1;
        // At the root: the start time of the class
        bit<64> v0;
        root_vtime.read(v0, 0);
        bit<64> start0;
        class_finish.read(start0, meta.cls);
        if (start0 < v0) {
            start0 = v0;
        }
        // In the class: the start time of the flow
        bit<64> v1;
        class_vtime.read(v1, meta.cls);
        bit<64> start1;
        flow_finish.read(start1, flow);
        if (start1 < v1) {
            start1 = v1;
        }
        if (start1 - v1 > MAX_AHEAD) {
            bit<32> n;
            ahead_drops.read(n, flow);
            ahead_drops.write(flow, n + 1);
            drop();
        } else {
            class_finish.write(meta.cls, start0 + (bit<64>) std.packet_length * class_cost);
            flow_finish.write(flow, start1 + (bit<64>) std.packet_length * flow_cost);
            meta.rank0 = start0;
            meta.rank1 = start1;
            meta.rank2 = start1;
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t std) {
    apply {
        // The ranks that the root and the packet's class node gave out
        if (meta.matched == 1) {
            bit<64> v0;
            root_vtime.read(v0, 0);
            if (meta.deq_rank0 > v0) {
                root_vtime.write(0, meta.deq_rank0);
            }
            bit<64> v1;
            class_vtime.read(v1, meta.cls);
            if (meta.deq_rank1 > v1) {
                class_vtime.write(meta.cls, meta.deq_rank1);
            }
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
