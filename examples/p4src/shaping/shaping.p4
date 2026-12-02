// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Strict priority with a rate limit, with ns3::P4PifoTreeScheduler (example
// p4-pifo-shaping), Tree root(a,b). The leaves a and b hold the packets of the
// classes A and B, first come first served (rank1 0).
// - rank0, at the root: the class's priority (flow_class), so the root sends A
//   before B whenever it may. A packet of no class goes to B.
// The program only classifies. The rate limit of A and the backlog limits are
// attributes of the scheduler, which the example sets: NodeRates=a:30Mbps (the
// token bucket of node a: the root schedules a no faster) and
// NodeLimits=a:32,b:32 (at most 32 packets per class, so that a class that
// waits does not fill the buffer of the tree, which the classes share).

#include <core.p4>
#include <v1model.p4>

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
    bit<32> leaf;  // LeafField: the class, a = 0, b = 1
    bit<64> rank0; // RankFields: the class's priority at the root
    bit<64> rank1; //   in the class's leaf: 0, first come first served
}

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
        actions = { set_class; }
        default_action = set_class(1, 1); // class B
        size = 8;
    }

    apply {
        if (!hdr.ipv4.isValid()) {
            drop();
            return;
        }
        if (ipv4_route.apply().hit) {
            flow_class.apply();
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t std) {
    apply { }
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
