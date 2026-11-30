// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Test program for the latency features (doc/latency-model.md): a parse state
// that extracts into a header union stack, which p4c writes as a "union_stack"
// extract ([stack, member]). A frame with EtherType 0x88b5 passes two parse
// states: Ethernet (14 bytes) and parse_us, which extracts us[0].h1 (1 byte)
// and us[1].h2 (2 bytes). Table t (union_stack_flowtable.txt) sends frames for
// 00:00:00:00:00:0b to port 1.

#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header h1_t {
    bit<8> f;
}

header h2_t {
    bit<16> g;
}

header_union u_t {
    h1_t h1;
    h2_t h2;
}

struct headers_t {
    ethernet_t ethernet;
    u_t[2]     us;
}

struct metadata_t {
}

parser MyParser(packet_in pkt, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t standard_metadata) {
    state start {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x88b5: parse_us;
            default: accept;
        }
    }

    state parse_us {
        pkt.extract(hdr.us.next.h1);
        pkt.extract(hdr.us.next.h2);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t standard_metadata) {
    action to_port(bit<9> port) {
        standard_metadata.egress_spec = port;
    }

    action drop() {
        mark_to_drop(standard_metadata);
    }

    table t {
        key = { hdr.ethernet.dstAddr: exact; }
        actions = { to_port; drop; }
        default_action = drop();
    }

    apply {
        t.apply();
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t standard_metadata) {
    apply { }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.us);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
