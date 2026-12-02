// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// The metadata that the switch writes for the program (suite p4-packet,
// timestamps.stf): a frame of EtherType 0x88B6 carries header info, which the
// program fills with the ingress and egress timestamps and with whether the
// parser found the frame too short for header extra, which follows info.

#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header info_t {
    bit<48> ingress_ts;   // ingress_global_timestamp
    bit<48> egress_ts;    // egress_global_timestamp
    bit<8>  too_short;    // 1: parser_error is PacketTooShort
    bit<8>  no_error;     // 1: parser_error is NoError
}

header extra_t {
    bit<512> x; // 64 bytes: a frame without it stays too short when padded to 60 bytes
}

struct headers_t {
    ethernet_t ethernet;
    info_t     info;
    extra_t    extra;
}

struct metadata_t {
}

parser MyParser(packet_in pkt, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t smeta) {
    state start {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x88B6: parse_info;
            default: accept;
        }
    }
    state parse_info {
        pkt.extract(hdr.info);
        pkt.extract(hdr.extra);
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
        if (hdr.info.isValid()) {
            hdr.info.ingress_ts = smeta.ingress_global_timestamp;
            hdr.info.too_short = smeta.parser_error == error.PacketTooShort ? 8w1 : 8w0;
            hdr.info.no_error = smeta.parser_error == error.NoError ? 8w1 : 8w0;
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t smeta) {
    apply {
        if (hdr.info.isValid()) {
            hdr.info.egress_ts = smeta.egress_global_timestamp;
        }
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.info);
        pkt.emit(hdr.extra);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
