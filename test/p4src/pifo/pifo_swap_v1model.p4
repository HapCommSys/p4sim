// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// The program that p4-queue-scheduler swaps to: its rank is a 16-bit field of another
// struct (other_meta_t.rank), the reverse of etherType[7:4], so that the
// frames leave in the reverse order of pifo_v1model.p4's mode 0.

#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

struct headers_t {
    ethernet_t ethernet;
}

struct other_meta_t {
    bit<16> rank;
}

parser MyParser(packet_in pkt, out headers_t hdr, inout other_meta_t meta,
                inout standard_metadata_t smeta) {
    state start {
        pkt.extract(hdr.ethernet);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout other_meta_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout other_meta_t meta,
                  inout standard_metadata_t smeta) {
    apply {
        if (smeta.ingress_port == 0) {
            smeta.egress_spec = 1;
            meta.rank = 15 - (bit<16>) hdr.ethernet.etherType[7:4];
        } else {
            mark_to_drop(smeta);
        }
    }
}

control MyEgress(inout headers_t hdr, inout other_meta_t meta,
                 inout standard_metadata_t smeta) {
    apply { }
}

control MyComputeChecksum(inout headers_t hdr, inout other_meta_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
