// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// P4PifoTreeScheduler (suite p4-queue-scheduler). A frame of EtherType 0x88B5
// carries a header with its leaf, a rank per level and a delay per level (ns,
// 0 for none); the ingress sends it from port 0 to port 1 with the leaf and the
// ranks as the scheduler's fields, and with the delays added to the ingress
// timestamp as its shaping times (shape0 to shape2, 0 without a delay). The
// egress writes into the same header the ranks that the levels gave out
// (deq_rank0 to deq_rank2), enq_qdepth and deq_qdepth. (The v1model of p4c has
// no qid for the program.)

#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header tree_t {
    bit<8> leaf;
    bit<16> rank0;
    bit<16> rank1;
    bit<16> rank2;
    bit<8> unused;
    bit<16> enqDepth;
    bit<16> deqDepth;
    bit<32> delay0;
    bit<32> delay1;
    bit<32> delay2;
}

struct headers_t {
    ethernet_t ethernet;
    tree_t tree;
}

struct metadata_t {
    bit<32> leaf;
    bit<64> rank0;
    bit<64> rank1;
    bit<64> rank2;
    bit<64> deq_rank0;
    bit<64> deq_rank1;
    bit<64> deq_rank2;
    bit<64> shape0;
    bit<64> shape1;
    bit<64> shape2;
}

parser MyParser(packet_in pkt, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t smeta) {
    state start {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x88B5: parse_tree;
            default: accept;
        }
    }
    state parse_tree {
        pkt.extract(hdr.tree);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t smeta) {
    apply {
        if (smeta.ingress_port == 0 && hdr.tree.isValid()) {
            smeta.egress_spec = 1;
            meta.leaf = (bit<32>) hdr.tree.leaf;
            meta.rank0 = (bit<64>) hdr.tree.rank0;
            meta.rank1 = (bit<64>) hdr.tree.rank1;
            meta.rank2 = (bit<64>) hdr.tree.rank2;
            bit<64> now = (bit<64>) smeta.ingress_global_timestamp;
            if (hdr.tree.delay0 != 0) {
                meta.shape0 = now + (bit<64>) hdr.tree.delay0;
            }
            if (hdr.tree.delay1 != 0) {
                meta.shape1 = now + (bit<64>) hdr.tree.delay1;
            }
            if (hdr.tree.delay2 != 0) {
                meta.shape2 = now + (bit<64>) hdr.tree.delay2;
            }
        } else {
            mark_to_drop(smeta);
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t smeta) {
    apply {
        hdr.tree.rank0 = (bit<16>) meta.deq_rank0;
        hdr.tree.rank1 = (bit<16>) meta.deq_rank1;
        hdr.tree.rank2 = (bit<16>) meta.deq_rank2;
        hdr.tree.enqDepth = (bit<16>) smeta.enq_qdepth;
        hdr.tree.deqDepth = (bit<16>) smeta.deq_qdepth;
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.tree);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
