// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Start-time fair queueing (STFQ) with ns3::P4PifoScheduler (example p4-pifo-stfq).
// The ingress gives each packet a rank, its start time in virtual time; the
// switch keeps one PIFO per output port and sends the packet with the smallest
// rank first.
// - flow_weight maps the IPv4 source address to a flow and its cost per byte,
//   the reciprocal of its weight: a flow of twice the weight advances its
//   finish time half as fast per byte, so it gets twice the link.
// - Start time S = max(V, the finish time of the flow's previous packet); the
//   packet's finish time is S + its length x the cost; its rank is S.
// - V, the virtual time, is the rank of the packet that left the queue last:
//   the egress writes it into virtual_time, a register that ingress and egress
//   share (declared outside both controls).
// - A flow may run at most MAX_AHEAD ahead of V: the ingress drops a packet
//   that would start later, without advancing the flow's finish time. This is
//   the buffer of each flow. Without it, the finish time of a flow that sends
//   faster than its share would run away from V, also for the packets that a
//   full PIFO drops, and the flow would starve.
// - Without a flow_weight entry a packet gets rank 0 and no drop: the example
//   empties the table for --scheduler=strict.

#include <core.p4>
#include <v1model.p4>

const bit<64> MAX_AHEAD = 30000; // virtual time: bytes x cost

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

struct headers_t {
    ethernet_t ethernet;
    ipv4_t     ipv4;
}

struct metadata_t {
    bit<64> rank; // the switch reads it by its name (RankField "rank")
}

register<bit<64>>(1) virtual_time; // V: the rank of the last packet to leave
register<bit<64>>(8) finish_time;  // per flow: the finish time of its last packet
register<bit<32>>(8) ahead_drops;  // per flow: packets dropped for MAX_AHEAD

parser MyParser(packet_in pkt, out headers_t hdr, inout metadata_t meta,
                inout standard_metadata_t std) {
    state start {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x0800: parse_ipv4;
            default: accept;
        }
    }
    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t std) {
    action drop() {
        mark_to_drop(std);
    }
    action forward(bit<9> port) {
        std.egress_spec = port;
    }
    table ipv4_route {
        key = { hdr.ipv4.dstAddr: exact; }
        actions = { forward; drop; }
        default_action = drop();
        size = 64;
    }

    bit<32> flow = 0;
    bit<64> cost = 0;
    action set_flow(bit<32> f, bit<64> c) {
        flow = f;
        cost = c;
    }
    table flow_weight {
        key = { hdr.ipv4.srcAddr: exact; }
        actions = { set_flow; NoAction; }
        default_action = NoAction();
        size = 8;
    }

    apply {
        if (!hdr.ipv4.isValid()) {
            drop();
            return;
        }
        ipv4_route.apply();
        if (!flow_weight.apply().hit) {
            return; // rank 0
        }
        // The start time of the packet is its rank, unless the flow is too far ahead
        bit<64> v;
        virtual_time.read(v, 0);
        bit<64> start;
        finish_time.read(start, flow);
        if (start < v) {
            start = v;
        }
        if (start - v > MAX_AHEAD) {
            bit<32> n;
            ahead_drops.read(n, flow);
            ahead_drops.write(flow, n + 1);
            drop();
        } else {
            finish_time.write(flow, start + (bit<64>) std.packet_length * cost);
            meta.rank = start;
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t std) {
    apply {
        virtual_time.write(0, meta.rank);
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.ipv4);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
