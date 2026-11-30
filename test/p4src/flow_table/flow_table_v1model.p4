// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Test program of the in-process flow-table loader (p4-flow-table-loader
// suite): tables with every match kind (exact, lpm, ternary, optional, range,
// a header's validity) on fields of 1, 9, 12, 16, 32, 48, 72 and 128 bits,
// actions with parameters of these widths, a table with entry timeouts, a
// keyless table, a constant default action, a direct counter and a direct
// meter, counter, meter and register arrays, and a table and an action whose
// short names two controls share. It is not meant to forward anything useful.

#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<8>  versionIhl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<16> flagsFrag;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

header ipv6_t {
    bit<32>  versionClassLabel;
    bit<16>  payloadLen;
    bit<8>   nextHdr;
    bit<8>   hopLimit;
    bit<128> srcAddr;
    bit<128> dstAddr;
}

header wide_t {
    bit<72> value;
    bit<12> vid;
    bit<3>  pcp;
    bit<1>  flag;
}

struct headers_t {
    ethernet_t ethernet;
    ipv4_t     ipv4;
    ipv6_t     ipv6;
    wide_t     wide;
}

struct metadata_t {
    bit<16> l4port;
    bit<32> color;
}

parser MyParser(packet_in pkt, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t sm) {
    state start {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x0800: parse_ipv4;
            0x86dd: parse_ipv6;
            0x9000: parse_wide;
            default: accept;
        }
    }
    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition accept;
    }
    state parse_ipv6 {
        pkt.extract(hdr.ipv6);
        transition accept;
    }
    state parse_wide {
        pkt.extract(hdr.wide);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t sm) {
    counter(8, CounterType.packets_and_bytes) frames;
    meter(4, MeterType.packets) limiter;
    meter(2, MeterType.bytes) byte_limiter;
    register<bit<32>>(4) reg32;
    register<bit<64>>(2) reg64;
    direct_counter(CounterType.packets_and_bytes) hits;
    direct_meter<bit<32>>(MeterType.packets) policer;

    action drop() {
        mark_to_drop(sm);
    }
    action forward(bit<9> port) {
        sm.egress_spec = port;
    }
    action set_all(bit<32> ip, bit<48> mac, bit<128> ip6, bit<9> port, bit<1> flag,
                   bit<72> wide, bit<12> vid) {
        hdr.ipv4.dstAddr = ip;
        hdr.ethernet.dstAddr = mac;
        hdr.ipv6.dstAddr = ip6;
        sm.egress_spec = port;
        hdr.wide.flag = flag;
        hdr.wide.value = wide;
        hdr.wide.vid = vid;
    }
    action count_forward(bit<9> port) {
        hits.count();
        sm.egress_spec = port;
    }
    action police_forward(bit<9> port) {
        policer.read(meta.color);
        sm.egress_spec = port;
    }
    action mcast(bit<16> group) {
        sm.mcast_grp = group;
    }
    action noop() {
    }

    table t_exact {
        key = {
            hdr.ipv4.dstAddr: exact;
            hdr.ethernet.dstAddr: exact;
            hdr.ipv6.dstAddr: exact;
            sm.ingress_port: exact;
            hdr.ipv4.isValid(): exact;
            hdr.wide.value: exact;
            hdr.wide.vid: exact;
            hdr.wide.flag: exact;
        }
        actions = { set_all; drop; noop; }
        default_action = noop();
    }
    table t_lpm {
        key = { hdr.ipv4.dstAddr: lpm; }
        actions = { forward; drop; mcast; }
        support_timeout = true;
    }
    table t_lpm6 {
        key = {
            hdr.ipv6.dstAddr: lpm;
            hdr.ethernet.etherType: exact;
        }
        actions = { forward; drop; }
    }
    table t_ternary {
        key = {
            hdr.ipv4.srcAddr: ternary;
            hdr.ethernet.srcAddr: ternary;
            hdr.ipv4.ttl: optional;
            hdr.ethernet.etherType: exact;
        }
        actions = { forward; drop; }
    }
    table t_range {
        key = {
            meta.l4port: range;
            hdr.ipv4.protocol: exact;
        }
        actions = { forward; drop; }
    }
    table t_keyless {
        actions = { forward; drop; }
    }
    table t_const_default {
        key = { hdr.ethernet.etherType: exact; }
        actions = { forward; drop; }
        const default_action = drop();
    }
    table t_counted {
        key = { hdr.ethernet.dstAddr: exact; }
        actions = { count_forward; }
        counters = hits;
    }
    table t_policed {
        key = { hdr.ethernet.dstAddr: exact; }
        actions = { police_forward; }
        meters = policer;
    }
    table t_dup {
        key = { hdr.ethernet.etherType: exact; }
        actions = { forward; }
    }

    apply {
        t_exact.apply();
        t_lpm.apply();
        t_lpm6.apply();
        t_ternary.apply();
        t_range.apply();
        t_keyless.apply();
        t_const_default.apply();
        t_counted.apply();
        t_policed.apply();
        t_dup.apply();
        frames.count(0);
        limiter.execute_meter(0, meta.color);
        byte_limiter.execute_meter(0, meta.color);
        reg32.write(0, 1);
        reg64.write(0, 1);
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t sm) {
    action noop() {
    }
    table t_dup {
        key = { sm.egress_port: exact; }
        actions = { noop; }
    }
    apply {
        t_dup.apply();
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.ipv4);
        pkt.emit(hdr.ipv6);
        pkt.emit(hdr.wide);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
