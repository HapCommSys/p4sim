// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Packet test program for a frame that goes back into the ingress many times,
// or without end (v1model). Every frame goes to port 1. EtherType 0x9001: the
// ingress resubmits the frame, 0x9002: the egress recirculates it; any other:
// neither. The first 16 bits after the Ethernet header say how often the frame
// goes back, 0xffff without end. meta.passes counts the times, preserved by
// resubmit and recirculation (@field_list(0)); the egress writes it into the
// low 16 bits of the source MAC.

#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header loop_t {
    bit<16> times;
}

struct headers_t {
    ethernet_t ethernet;
    loop_t     loop;
}

struct metadata_t {
    @field_list(0)
    bit<16> passes;
}

parser MyParser(packet_in pkt, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t smeta) {
    state start {
        pkt.extract(hdr.ethernet);
        pkt.extract(hdr.loop);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t smeta) {
    apply {
        smeta.egress_spec = 1;
        if (hdr.ethernet.etherType == 0x9001 &&
            (hdr.loop.times == 0xffff || meta.passes < hdr.loop.times)) {
            meta.passes = meta.passes + 1;
            resubmit_preserving_field_list(0);
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t smeta) {
    apply {
        if (hdr.ethernet.etherType == 0x9002 &&
            (hdr.loop.times == 0xffff || meta.passes < hdr.loop.times)) {
            meta.passes = meta.passes + 1;
            recirculate_preserving_field_list(0);
        }
        hdr.ethernet.srcAddr[15:0] = meta.passes;
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.loop);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
