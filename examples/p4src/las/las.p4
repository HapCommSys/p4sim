// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// Least attained service (LAS) (example p4-pifo-las). The rank of a packet is
// the number of bytes that its TCP flow sent through the switch before it, so a
// new flow goes first and a long flow waits: short flows finish early without
// the switch knowing how long a flow is.
// - A flow is a hash of the addresses and ports into FLOWS slots of attained; a
//   SYN starts it at 0.
// - meta.rank goes to ns3::P4PifoScheduler (RankField "rank"). The register
//   approximation chooses how a switch without PIFOs uses the rank:
//   0: not at all (FIFO, or a PIFO), 1: SP-PIFO on the 8 priority queues,
//   2: AIFO on one FIFO (sp_pifo.p4, aifo.p4).

#include <core.p4>
#include <v1model.p4>

#include "../pifo_approx/sp_pifo.p4"
#include "../pifo_approx/aifo.p4"

const bit<32> FLOWS = 4096;
const bit<8> TCP_SYN = 0x02;
const bit<9> DROP_PORT = 511; // mark_to_drop() sends a packet there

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

header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<4>  res;
    bit<8>  flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

struct headers_t {
    ethernet_t ethernet;
    ipv4_t     ipv4;
    tcp_t      tcp;
}

struct metadata_t {
    bit<64> rank; // the switch reads it by its name (RankField "rank")
}

register<bit<64>>(FLOWS) attained; // per flow: bytes sent through the switch
register<bit<8>>(1) approximation; // 0: none, 1: SP-PIFO, 2: AIFO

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
            6: parse_tcp;
            default: accept;
        }
    }
    state parse_tcp {
        pkt.extract(hdr.tcp);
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

    apply {
        if (!hdr.ipv4.isValid()) {
            drop();
            return;
        }
        ipv4_route.apply();
        bit<32> flow = 0;
        if (hdr.tcp.isValid()) {
            hash(flow, HashAlgorithm.crc32, (bit<32>) 0,
                 { hdr.ipv4.srcAddr, hdr.ipv4.dstAddr, hdr.tcp.srcPort, hdr.tcp.dstPort },
                 FLOWS);
            if ((hdr.tcp.flags & TCP_SYN) == 0) {
                attained.read(meta.rank, flow);
            }
        }
        bit<8> mode;
        approximation.read(mode, 0);
        if (mode == 1) {
            sp_pifo.apply(meta.rank, std);
        } else if (mode == 2) {
            aifo.apply(meta.rank, std);
        }
        // Only bytes that go on count: AIFO's drops do not, or a flow's
        // retransmissions would get ever larger ranks
        if (hdr.tcp.isValid() && std.egress_spec != DROP_PORT) {
            attained.write(flow, meta.rank + (bit<64>) std.packet_length);
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t std) {
    AifoEgress() aifo_egress;

    apply {
        aifo_egress.apply(std);
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.ipv4);
        pkt.emit(hdr.tcp);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
