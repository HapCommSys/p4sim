# ──────────────────────────────────────────────────────────────────────
# P4Sim examples — CMake build definitions
# ──────────────────────────────────────────────────────────────────────
# Common library sets used by most examples.  Collecting them in
# variables keeps the per-target blocks short and easy to maintain.
# ──────────────────────────────────────────────────────────────────────

# Base libraries required by virtually every P4 example
set(P4SIM_BASE_LIBS
  ${libp4sim}
  ${libinternet}
  ${libapplications}
  ${libnetwork}
)

# Base + CSMA (the most common combination)
set(P4SIM_CSMA_LIBS ${P4SIM_BASE_LIBS} ${libcsma})

# ========================= V1model Architecture =======================
# 3 hosts, 1 switch — the first example, and a test bed for own P4 programs
build_lib_example(
  NAME p4-hello
  SOURCE_FILES p4-hello.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# 2 hosts, 1 switch - Calculator P4 program
build_lib_example(
  NAME p4-calc
  SOURCE_FILES p4-calc.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 2 hosts, 1 switch — IPv4 forwarding
build_lib_example(
  NAME p4-v1model-ipv4-forwarding
  SOURCE_FILES p4-v1model-ipv4-forwarding.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 2 hosts, 1 switch — the same over point-to-point or CSMA links (bridge ports)
build_lib_example(
  NAME p4-v1model-ipv4-forwarding-bridge
  SOURCE_FILES p4-v1model-ipv4-forwarding-bridge.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 3 hosts, 3 routers (line topology) — L3 forwarding
build_lib_example(
  NAME p4-l3-router
  SOURCE_FILES p4-l3-router.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 4 hosts, 4 switches — IPv4 forwarding
build_lib_example(
  NAME p4-basic-example
  SOURCE_FILES p4-basic-example.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 3 hosts, 3 switches — tunnel with custom header
build_lib_example(
  NAME p4-basic-tunnel
  SOURCE_FILES p4-basic-tunnel.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# 4 hosts, 4 switches — stateful firewall
build_lib_example(
  NAME p4-firewall
  SOURCE_FILES p4-firewall.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 4 hosts, 4 switches — in-band link monitoring
build_lib_example(
  NAME p4-link-monitoring
  SOURCE_FILES p4-link-monitoring.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# Spine-leaf topology — ECMP load balancing
build_lib_example(
  NAME p4-spine-leaf-topo
  SOURCE_FILES p4-spine-leaf-topo.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# Fat-tree topology — auto-generated with P4 switches
build_lib_example(
  NAME p4-topo-fattree
  SOURCE_FILES p4-topo-fattree.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# Benchmark: packets per wall-clock second, scale (doc/performance.md)
build_lib_example(
  NAME p4-benchmark
  SOURCE_FILES p4-benchmark.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# Source routing with custom headers
build_lib_example(
  NAME p4-source-routing
  SOURCE_FILES p4-source-routing.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 5 hosts, 3 switches — ECN marking at a congested port (tutorial ecn)
build_lib_example(
  NAME p4-ecn
  SOURCE_FILES p4-ecn.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# 5 hosts, 3 switches — multi-hop route inspection (tutorial mri)
build_lib_example(
  NAME p4-mri
  SOURCE_FILES p4-mri.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# 4 hosts, 1 switch — multicast to a group of ports (tutorial multicast)
build_lib_example(
  NAME p4-multicast
  SOURCE_FILES p4-multicast.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# Runtime controller — flow-table updates
build_lib_example(
  NAME p4-basic-controller
  SOURCE_FILES p4-basic-controller.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# Strict-priority queues, with the classification in the P4 program
build_lib_example(
  NAME p4-priority-queues
  SOURCE_FILES p4-priority-queues.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# CoDel in the egress: active queue management against bufferbloat; --model=ns3
# runs an ns-3 router with CoDelQueueDisc instead, as a baseline
build_lib_example(
  NAME p4-codel
  SOURCE_FILES p4-codel.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS} ${libpoint-to-point} ${libtraffic-control}
)

# RED with ECN in the egress: congestion marks instead of drops
build_lib_example(
  NAME p4-red
  SOURCE_FILES p4-red.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# Weighted fair queueing: STFQ ranks from the P4 program, served by one PIFO per
# output port (QueueScheduler ns3::P4PifoScheduler)
build_lib_example(
  NAME p4-pifo-stfq
  SOURCE_FILES p4-pifo-stfq.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# Least attained service: short TCP flows pass long ones; FIFO, SP-PIFO, AIFO and
# PIFO side by side
build_lib_example(
  NAME p4-pifo-las
  SOURCE_FILES p4-pifo-las.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# Earliest deadline first: three traffic classes with deadlines; FIFO, SP-PIFO,
# AIFO and PIFO side by side
build_lib_example(
  NAME p4-pifo-edf
  SOURCE_FILES p4-pifo-edf.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# Hierarchical fair queueing with a PIFO tree (QueueScheduler
# ns3::P4PifoTreeScheduler), next to flat fair queueing
build_lib_example(
  NAME p4-pifo-hpfq
  SOURCE_FILES p4-pifo-hpfq.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# Strict priority with a rate limit: shaping with a PIFO tree
# (ShapingFields of ns3::P4PifoTreeScheduler)
build_lib_example(
  NAME p4-pifo-shaping
  SOURCE_FILES p4-pifo-shaping.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# What makes up the one-way delay through a P4 switch
build_lib_example(
  NAME p4-latency
  SOURCE_FILES p4-latency.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# L2 learning: the controller fills the tables from the digests of the switch
build_lib_example(
  NAME p4-l2-learning
  SOURCE_FILES p4-l2-learning.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# Controller with action profiles
build_lib_example(
  NAME p4-controller-action-profile
  SOURCE_FILES p4-controller-action-profile.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# QoS-aware queuing test
build_lib_example(
  NAME p4-queue-test
  SOURCE_FILES p4-queue-test.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# IPv4 forwarding with NetAnim visualisation
build_lib_example(
  NAME p4-ipv4-animation
  SOURCE_FILES p4-ipv4-animation.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS} ${libnetanim} ${libmobility}
)

# ========================= PSA Architecture ===========================

# 2 hosts, 1 switch — IPv4 forwarding (PSA)
build_lib_example(
  NAME p4-psa-ipv4-forwarding
  SOURCE_FILES p4-psa-ipv4-forwarding.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 3 hosts, 1 switch — a policer with the Meter and Counter externs (PSA)
build_lib_example(
  NAME p4-psa-meter
  SOURCE_FILES p4-psa-meter.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# 2 hosts, 2 switches — ECMP with the Hash and Counter externs (PSA)
build_lib_example(
  NAME p4-psa-ecmp
  SOURCE_FILES p4-psa-ecmp.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# ========================= PNA Architecture ===========================

# 2 hosts, 1 internhosts (node with PNA arch) — IPv4 forwarding (PNA)
build_lib_example(
  NAME p4-pna-ipv4-forwarding
  SOURCE_FILES p4-pna-ipv4-forwarding.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# ========================= Non-P4 Helpers =============================

# P2P channel with custom header (no P4 program)
build_lib_example(
  NAME p4-p2p-custom-header-test
  SOURCE_FILES p4-p2p-custom-header-test.cc
  LIBRARIES_TO_LINK ${P4SIM_BASE_LIBS}
)

# ns-3 simulation of a k-ary Fat-Tree data-center network topology (no P4 program)
build_lib_example(
  NAME topo-fattree
  SOURCE_FILES topo-fattree.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS} ${libnix-vector-routing}
)

# ========================= Unit / Dev Tests ===========================

# Custom header parsing test
build_lib_example(
  NAME p4-custom-header-test
  SOURCE_FILES p4-custom-header-test.cc
  LIBRARIES_TO_LINK ${libp4sim}
)

# ========================= This branch: VOQ + fabric Traffic Manager ==================

# 2 hosts, 1 switch — end-to-end integration check for the VOQ + fabric datapath
build_lib_example(
  NAME p4-voq-fabric-integration
  SOURCE_FILES p4-voq-fabric-integration.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 2 hosts, 1 switch — throughput benchmark for the VOQ + fabric datapath
build_lib_example(
  NAME p4-voq-fabric-throughput
  SOURCE_FILES p4-voq-fabric-throughput.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)

# 2 hosts, 1 switch — strict-priority demo (HIGH vs LOW flow) over the VOQ path
build_lib_example(
  NAME p4-voq-fabric-priority
  SOURCE_FILES p4-voq-fabric-priority.cc
  LIBRARIES_TO_LINK ${P4SIM_CSMA_LIBS}
)
