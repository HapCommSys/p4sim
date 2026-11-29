// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Test program for a port without a queue (doc/latency-model.md): the egress
// changes the size of a frame. Host i has the address 00:00:00:00:00:0a + i,
// and its frames go to port i. By EtherType, the egress
// - 0x88b6: adds a 100-byte header after Ethernet;
// - 0x88b7: removes the 100-byte header that follows Ethernet;
// - 0x88b8: drops the frame;
// and leaves other frames as they are.

#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header pad_t {
    bit<800> data;
}

struct headers_t {
    ethernet_t ethernet;
    pad_t      pad;
}

struct metadata_t {
}

parser MyParser(packet_in pkt, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t standard_metadata) {
    state start {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x88b7: parse_pad;
            default: accept;
        }
    }

    state parse_pad {
        pkt.extract(hdr.pad);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t standard_metadata) {
    apply {
        standard_metadata.egress_spec = (bit<9>)(hdr.ethernet.dstAddr[7:0] - 8w0x0a);
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t standard_metadata) {
    apply {
        if (hdr.ethernet.etherType == 0x88b6) {
            hdr.pad.setValid();
            hdr.pad.data = 0;
        } else if (hdr.ethernet.etherType == 0x88b7) {
            hdr.pad.setInvalid();
        } else if (hdr.ethernet.etherType == 0x88b8) {
            mark_to_drop(standard_metadata);
        }
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.pad);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
