// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// RED with ECN in the egress (example p4-red). The egress sees the queue depth
// that each packet found when it was enqueued (enq_qdepth), and keeps a moving
// average of it per egress port: avg += (depth - avg) / 2^W_SHIFT, in fixed
// point with 8 fractional bits. A packet is congested with a probability that
// grows with avg ("gentle" RED, MAX_P = 1/10):
// - avg below MIN_TH: 0;
// - from MIN_TH to MAX_TH: from 0 to MAX_P;
// - from MAX_TH to 2 * MAX_TH: from MAX_P to 1;
// - above: 1.
// (Without RED's correction by the packets since the last mark.) The average
// changes only when packets leave, so a slow one would stay high after the
// queue has drained, and RED would drop or mark the next packets anyway:
// without RED's decay over idle time, the weight here is large (1/16).
// A congested packet that is ECN-capable gets ECN 3 (congestion experienced),
// as Linux RED with ECN does: ECN 1 or 2, and ECN 3 too, which an earlier
// switch set and which counts as a mark. A packet that is not ECN-capable is
// dropped, and so is one with IPv4 options, as the switch updates the checksum
// of the 20-byte header only. The metadata are those of the output queues (the
// default path of the switch): with EnableVoqFabric, enq_qdepth is the depth of
// another queue. Registers count the packets, their time in the queue
// (deq_timedelta, in nanoseconds), the marks and the drops.

#include <core.p4>
#include <v1model.p4>

const bit<32> MIN_TH = 30 << 8;   // packets, fixed point
const bit<32> MAX_TH = 90 << 8;
const bit<32> P_SCALE = 10;       // 1 / MAX_P
const bit<32> PORTS = 8;          // registers per egress port
#define W_SHIFT 4                 // weight of a new sample: 2^-4

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<6>  dscp;
    bit<2>  ecn;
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
}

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

    apply {
        if (hdr.ipv4.isValid()) {
            ipv4_route.apply();
        } else {
            drop();
        }
    }
}

control MyEgress(inout headers_t hdr, inout metadata_t meta,
                 inout standard_metadata_t std) {
    register<bit<32>>(PORTS) avg_qdepth;     // the moving average, 8 fractional bits
    register<bit<32>>(PORTS) packets;        // packets that left the queue
    register<bit<64>>(PORTS) queue_time;     // their total time in the queue (ns)
    register<bit<32>>(PORTS) max_queue_time; // the longest one (ns)
    register<bit<32>>(PORTS) marks;          // packets marked ECN 3
    register<bit<32>>(PORTS) drops;          // packets dropped

    apply {
        bit<32> port = (bit<32>) std.egress_port;

        bit<32> n;
        packets.read(n, port);
        packets.write(port, n + 1);
        bit<64> total;
        queue_time.read(total, port);
        queue_time.write(port, total + (bit<64>) std.deq_timedelta);
        bit<32> longest;
        max_queue_time.read(longest, port);
        if (std.deq_timedelta > longest) {
            max_queue_time.write(port, std.deq_timedelta);
        }

        bit<32> avg;
        avg_qdepth.read(avg, port);
        avg = avg - (avg >> W_SHIFT) + ((((bit<32>) std.enq_qdepth) << 8) >> W_SHIFT);
        avg_qdepth.write(port, avg);

        // r is uniform in [0, P_SCALE * range): congested if r < P_SCALE * range * p
        bool congested = false;
        bit<32> r;
        if (avg >= 2 * MAX_TH) {
            congested = true;
        } else if (avg >= MAX_TH) {
            // p = MAX_P + (1 - MAX_P) * (avg - MAX_TH) / MAX_TH
            random(r, 0, P_SCALE * MAX_TH - 1);
            congested = r < MAX_TH + (P_SCALE - 1) * (avg - MAX_TH);
        } else if (avg > MIN_TH) {
            // p = MAX_P * (avg - MIN_TH) / (MAX_TH - MIN_TH)
            random(r, 0, P_SCALE * (MAX_TH - MIN_TH) - 1);
            congested = r < avg - MIN_TH;
        }
        if (congested && hdr.ipv4.isValid()) {
            if (hdr.ipv4.ecn != 0 && hdr.ipv4.ihl == 5) {
                hdr.ipv4.ecn = 3;
                bit<32> m;
                marks.read(m, port);
                marks.write(port, m + 1);
            } else {
                mark_to_drop(std);
                bit<32> d;
                drops.read(d, port);
                drops.write(port, d + 1);
            }
        }
    }
}

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply {
        // Only for a header without options: the field list covers 20 bytes
        update_checksum(
            hdr.ipv4.isValid() && hdr.ipv4.ihl == 5,
            { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.dscp, hdr.ipv4.ecn,
              hdr.ipv4.totalLen, hdr.ipv4.identification, hdr.ipv4.flags,
              hdr.ipv4.fragOffset, hdr.ipv4.ttl, hdr.ipv4.protocol,
              hdr.ipv4.srcAddr, hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

control MyDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.ipv4);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
