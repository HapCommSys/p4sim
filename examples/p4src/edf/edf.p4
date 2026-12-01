// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Earliest deadline first (EDF) (example p4-pifo-edf). The rank of a packet is
// the time by which it must leave the queue: its arrival time plus the deadline
// of its traffic class, so the packet that is due first goes first.
// - deadline maps the UDP destination port to a class and its deadline, in ns
//   (P4sim's timestamps are in nanoseconds). Other packets get rank 0.
// - The egress counts per class the packets, those that waited longer than
//   their deadline (late), and their time in the queue.
// - meta.rank goes to ns3::P4PifoScheduler (RankField "rank"). The register
//   approximation chooses how a switch without PIFOs uses the rank:
//   0: not at all (FIFO, or a PIFO), 1: SP-PIFO on the 8 priority queues,
//   2: AIFO on one FIFO (sp_pifo.p4, aifo.p4).

#include <core.p4>
#include <v1model.p4>

#include "../pifo_approx/sp_pifo.p4"
#include "../pifo_approx/aifo.p4"

const bit<32> CLASSES = 4;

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

header udp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> length;
    bit<16> checksum;
}

struct headers_t {
    ethernet_t ethernet;
    ipv4_t     ipv4;
    udp_t      udp;
}

struct metadata_t {
    bit<64> rank;     // the switch reads it by its name (RankField "rank")
    bit<32> class;    // traffic class, CLASSES if none
    bit<32> deadline; // ns
}

register<bit<8>>(1) approximation;          // 0: none, 1: SP-PIFO, 2: AIFO
register<bit<64>>(CLASSES) packets;         // per class: packets that left the queue
register<bit<64>>(CLASSES) late;            // per class: those that waited too long
register<bit<64>>(CLASSES) queue_time;      // per class: their time in the queue, ns
register<bit<32>>(CLASSES) max_queue_time;  // per class: the longest, ns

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
        transition select(hdr.ipv4.protocol) {
            17: parse_udp;
            default: accept;
        }
    }
    state parse_udp {
        pkt.extract(hdr.udp);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyIngress(inout headers_t hdr, inout metadata_t meta,
                  inout standard_metadata_t std) {
    SpPifo() sp_pifo;
    Aifo() aifo;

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

    action set_deadline(bit<32> c, bit<32> ns) {
        meta.class = c;
        meta.deadline = ns;
    }
    table deadline {
        key = { hdr.udp.dstPort: exact; }
        actions = { set_deadline; NoAction; }
        default_action = NoAction();
        size = 16;
    }

    apply {
        if (!hdr.ipv4.isValid()) {
            drop();
            return;
        }
        ipv4_route.apply();
        meta.class = CLASSES;
        if (hdr.udp.isValid() && deadline.apply().hit) {
            meta.rank = (bit<64>) std.ingress_global_timestamp + (bit<64>) meta.deadline;
        }
        bit<8> mode;
        approximation.read(mode, 0);
        if (mode == 1) {
            sp_pifo.apply(meta.rank, std);
        } else if (mode == 2) {
            aifo.apply(meta.rank, std);
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t std) {
    AifoEgress() aifo_egress;

    apply {
        aifo_egress.apply(std);
        if (meta.class < CLASSES) {
            bit<64> n;
            packets.read(n, meta.class);
            packets.write(meta.class, n + 1);
            if (std.deq_timedelta > meta.deadline) {
                late.read(n, meta.class);
                late.write(meta.class, n + 1);
            }
            queue_time.read(n, meta.class);
            queue_time.write(meta.class, n + (bit<64>) std.deq_timedelta);
            bit<32> longest;
            max_queue_time.read(longest, meta.class);
            if (std.deq_timedelta > longest) {
                max_queue_time.write(meta.class, std.deq_timedelta);
            }
        }
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.ipv4);
        pkt.emit(hdr.udp);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
