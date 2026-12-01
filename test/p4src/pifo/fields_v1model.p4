// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// The input and output fields of a queue scheduler (suite p4-queue-scheduler).
// The ingress sends the frames of port 0 to port 1 and writes two fields that
// the test scheduler reads: a = etherType[7:0], and a 64-bit field. The
// scheduler writes out0 and out1 before the egress, which puts them into the
// source address: out0 ++ out1.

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

struct metadata_t {
    bit<8> a;
    bit<64> wide;
    bit<16> out0;
    bit<32> out1;
}

parser MyParser(packet_in pkt, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t smeta) {
    state start {
        pkt.extract(hdr.ethernet);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t smeta) {
    apply {
        if (smeta.ingress_port == 0) {
            smeta.egress_spec = 1;
            meta.a = hdr.ethernet.etherType[7:0];
            meta.wide = 64w0xFEDCBA9876543210 + (bit<64>) hdr.ethernet.etherType[7:0];
        } else {
            mark_to_drop(smeta);
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t smeta) {
    apply {
        hdr.ethernet.srcAddr = meta.out0 ++ meta.out1;
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
