// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 TU Dresden. Author: Mingyu Ma <mingyu.ma@tu-dresden.de>

// CoDel in the egress (example p4-codel), the way P4-CoDel (Kundel et al.,
// 2018) runs it on a Tofino switch. The egress pipeline runs when a packet
// leaves its queue, so it sees how long the packet waited (deq_timedelta) and
// can drop it there, as CoDel drops at dequeue. The state machine is that of
// RFC 8289 (and Linux), per egress port:
// - A packet that waited less than TARGET, or leaves at most one packet behind
//   in its queue (deq_qdepth), ends a period of waits above TARGET.
// - Once the waits have stayed above TARGET for INTERVAL, CoDel starts
//   dropping: this packet, then one when drop_next is due, with drop_next
//   INTERVAL / sqrt(count) after the previous one, until a packet waits less
//   than TARGET again. RFC 8289 drops in a loop at dequeue; here the packets
//   that leave one after the other at the same time play the loop.
// - A new period that starts less than 16 x INTERVAL after the last scheduled
//   drop resumes at count - last_count, if that is above 1, and else at 1.
// The switch cannot take a square root: the table control_law holds
// INTERVAL / sqrt(count) for ranges of count (flowtable_0.txt, written by
// control_law.py).
// The metadata are those of the output queues (the default path of the switch):
// with EnableVoqFabric, deq_qdepth is the depth of another queue. codel_on
// (written by the flow table, and by the example for --aqm=none) turns CoDel on
// and off; the statistics registers count in both cases. Times are in
// nanoseconds: P4sim's timestamps count nanoseconds, BMv2's microseconds.

#include <core.p4>
#include <v1model.p4>

const bit<32> TARGET = 5000000;     // 5 ms
const bit<48> INTERVAL = 100000000; // 100 ms
const bit<32> PORTS = 8;            // registers per egress port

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
    bit<32> count; // CoDel's drop count, the key of control_law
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
    register<bit<1>>(1) codel_on;              // 1: CoDel drops
    register<bit<48>>(PORTS) first_above_time; // when the waits will have been above TARGET for INTERVAL; 0: not above
    register<bit<1>>(PORTS) dropping;          // in a dropping period
    register<bit<48>>(PORTS) drop_next;        // when the next drop is due
    register<bit<1>>(PORTS) schedule_next;     // the last packet was dropped: schedule the next drop
    register<bit<32>>(PORTS) drop_count;       // CoDel's count
    register<bit<32>>(PORTS) last_count;       // the count at the start of the last period

    register<bit<32>>(PORTS) packets;          // packets that left the queue
    register<bit<64>>(PORTS) queue_time;       // their total time in the queue (ns)
    register<bit<32>>(PORTS) max_queue_time;   // the longest one (ns)
    register<bit<32>>(PORTS) drops;            // packets that CoDel dropped

    bit<48> gap;
    action set_gap(bit<48> g) {
        gap = g;
    }
    table control_law {
        key = { meta.count: range; }
        actions = { set_gap; }
        default_action = set_gap(390625); // INTERVAL / sqrt(65536), beyond the table
        size = 512;
    }

    apply {
        bit<32> port = (bit<32>) std.egress_port;
        bit<32> sojourn = std.deq_timedelta;

        bit<32> n;
        packets.read(n, port);
        packets.write(port, n + 1);
        bit<64> total;
        queue_time.read(total, port);
        queue_time.write(port, total + (bit<64>) sojourn);
        bit<32> longest;
        max_queue_time.read(longest, port);
        if (sojourn > longest) {
            max_queue_time.write(port, sojourn);
        }

        bit<1> on;
        codel_on.read(on, 0);
        if (on == 1) {
            bit<48> now = std.egress_global_timestamp;

            // Have the waits been above TARGET for INTERVAL? (RFC 8289: at most
            // one packet of up to an MTU may stay in the queue)
            bool okToDrop = false;
            bit<48> firstAbove;
            first_above_time.read(firstAbove, port);
            if (sojourn < TARGET || std.deq_qdepth <= 1) {
                firstAbove = 0;
            } else if (firstAbove == 0) {
                firstAbove = now + INTERVAL;
            } else if (now >= firstAbove) {
                okToDrop = true;
            }
            first_above_time.write(port, firstAbove);

            bit<1> inDropping;
            dropping.read(inDropping, port);
            bit<48> next;
            drop_next.read(next, port);
            bit<1> scheduleNext;
            schedule_next.read(scheduleNext, port);
            bit<32> count;
            drop_count.read(count, port);

            bool drop = false;
            bool lookUp = false; // next = base + INTERVAL / sqrt(count)
            bit<48> base = next;
            if (inDropping == 1) {
                if (!okToDrop) {
                    inDropping = 0; // a short wait again: the period ends
                    scheduleNext = 0;
                } else if (scheduleNext == 1) {
                    lookUp = true; // the next drop after the one before this packet
                }
            } else if (okToDrop) {
                // A new period: drop now. One that starts soon after the last
                // one resumes at the count of that one's own drops.
                drop = true;
                inDropping = 1;
                bit<32> last;
                last_count.read(last, port);
                bit<32> delta = count - last;
                if (delta > 1 && now < next + 16 * INTERVAL) {
                    count = delta;
                } else {
                    count = 1;
                }
                last_count.write(port, count);
                base = now;
                lookUp = true;
            }
            if (lookUp) {
                meta.count = count;
                control_law.apply();
                next = base + gap;
                scheduleNext = 0;
            }
            if (inDropping == 1 && !drop && now >= next) {
                // The next drop is due
                drop = true;
                count = count + 1;
                scheduleNext = 1;
            }
            dropping.write(port, inDropping);
            drop_next.write(port, next);
            schedule_next.write(port, scheduleNext);
            drop_count.write(port, count);

            if (drop) {
                mark_to_drop(std);
                bit<32> d;
                drops.read(d, port);
                drops.write(port, d + 1);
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
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(), MyComputeChecksum(),
         MyDeparser()) main;
