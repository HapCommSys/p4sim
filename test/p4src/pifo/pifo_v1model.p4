// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// P4PifoScheduler (suite p4-queue-scheduler). The ingress sends the frames of port 0
// to port 1, with the priority etherType[2:0], and writes the rank as the
// register rank_mode says:
//   0: etherType[7:4], 1: 0 for every frame, 2: 7 - priority.
// The egress writes enq_qdepth and deq_qdepth into the source address, as
// 5w0 ++ enq_qdepth ++ 5w0 ++ deq_qdepth.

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
    bit<32> rank;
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
    register<bit<8>>(1) rank_mode;

    apply {
        if (smeta.ingress_port == 0) {
            smeta.egress_spec = 1;
            smeta.priority = hdr.ethernet.etherType[2:0];
            bit<8> mode;
            rank_mode.read(mode, 0);
            if (mode == 0) {
                meta.rank = (bit<32>) hdr.ethernet.etherType[7:4];
            } else if (mode == 1) {
                meta.rank = 0;
            } else {
                meta.rank = 7 - (bit<32>) smeta.priority;
            }
        } else {
            mark_to_drop(smeta);
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t smeta) {
    apply {
        hdr.ethernet.srcAddr = 5w0 ++ smeta.enq_qdepth ++ 5w0 ++ smeta.deq_qdepth;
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
