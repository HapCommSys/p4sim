// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Packet test program, PSA version of loop_v1model.p4. Every frame goes to
// port 1. EtherType 0x9001: the ingress resubmits the frame without end (PSA
// keeps no metadata across a resubmit, so the program cannot count), 0x9002:
// the ingress sends it to PSA_PORT_RECIRCULATE as often as the first 16 bits
// after the Ethernet header say, 0xffff without end, 0x9003: the egress clones
// it to clone session 5 and drops it, as often as those bits say, so that only
// the last clone leaves; any other: none of these. The ingress counts the
// recirculations, and the egress the clones, in the low 16 bits of the source
// MAC, which the frame carries from pass to pass.

#include <core.p4>
#include <bmv2/psa.p4>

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

struct empty_t {
}

parser IngressParserImpl(packet_in pkt, out headers_t hdr, inout empty_t meta,
                         in psa_ingress_parser_input_metadata_t istd,
                         in empty_t resubmit_meta, in empty_t recirculate_meta) {
    state start {
        pkt.extract(hdr.ethernet);
        pkt.extract(hdr.loop);
        transition accept;
    }
}

control IngressImpl(inout headers_t hdr, inout empty_t meta,
                    in psa_ingress_input_metadata_t istd,
                    inout psa_ingress_output_metadata_t ostd) {
    apply {
        send_to_port(ostd, (PortId_t) 32w1);
        if (hdr.ethernet.etherType == 0x9001) {
            ostd.resubmit = true;
        } else if (hdr.ethernet.etherType == 0x9002 &&
                   (hdr.loop.times == 0xffff || hdr.ethernet.srcAddr[15:0] < hdr.loop.times)) {
            hdr.ethernet.srcAddr[15:0] = hdr.ethernet.srcAddr[15:0] + 1;
            send_to_port(ostd, PSA_PORT_RECIRCULATE);
        }
    }
}

control IngressDeparserImpl(packet_out pkt, out empty_t clone_i2e_meta,
                            out empty_t resubmit_meta, out empty_t normal_meta,
                            inout headers_t hdr, in empty_t meta,
                            in psa_ingress_output_metadata_t istd) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.loop);
    }
}

parser EgressParserImpl(packet_in pkt, out headers_t hdr, inout empty_t meta,
                        in psa_egress_parser_input_metadata_t istd,
                        in empty_t normal_meta, in empty_t clone_i2e_meta,
                        in empty_t clone_e2e_meta) {
    state start {
        pkt.extract(hdr.ethernet);
        pkt.extract(hdr.loop);
        transition accept;
    }
}

control EgressImpl(inout headers_t hdr, inout empty_t meta,
                   in psa_egress_input_metadata_t istd,
                   inout psa_egress_output_metadata_t ostd) {
    apply {
        if (hdr.ethernet.etherType == 0x9003 &&
            (hdr.loop.times == 0xffff || hdr.ethernet.srcAddr[15:0] < hdr.loop.times)) {
            hdr.ethernet.srcAddr[15:0] = hdr.ethernet.srcAddr[15:0] + 1;
            ostd.clone = true;
            ostd.clone_session_id = (CloneSessionId_t) 16w5;
            ostd.drop = true;
        }
    }
}

control EgressDeparserImpl(packet_out pkt, out empty_t clone_e2e_meta,
                           out empty_t recirculate_meta, inout headers_t hdr,
                           in empty_t meta, in psa_egress_output_metadata_t istd,
                           in psa_egress_deparser_input_metadata_t edstd) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.loop);
    }
}

IngressPipeline(IngressParserImpl(), IngressImpl(), IngressDeparserImpl()) ip;

EgressPipeline(EgressParserImpl(), EgressImpl(), EgressDeparserImpl()) ep;

PSA_Switch(ip, PacketReplicationEngine(), ep, BufferingQueueingEngine()) main;
