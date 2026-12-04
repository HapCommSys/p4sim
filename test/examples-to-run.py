#! /usr/bin/env python3
# -*- Mode: python; py-indent-offset: 4; indent-tabs-mode: nil; coding: utf-8; -*-

# test.py and run-tests.sh run every example below, with its arguments, and check
# that it finishes with exit code 0. The examples check their results and exit
# with 1 if a check fails.
#
# Each tuple is (example name with arguments, do_run, do_valgrind_run). test.py
# reads this file as text: write every argument literally (no variables) and do
# not use a closing square bracket inside the list.
#
# The BMv2 pipeline log is off by default (BmLogLevel), which keeps the examples
# fast and leaves nothing in /tmp. They run in parallel safely: every switch
# reserves its own Thrift port (see the ThriftPort attribute).

cpp_examples = [
    ("p4-hello", "True", "False"),
    ("p4-v1model-ipv4-forwarding", "True", "False"),
    ("p4-v1model-ipv4-forwarding --model=1", "True", "False"),
    ("p4-psa-ipv4-forwarding", "True", "False"),
    ("p4-psa-meter", "True", "False"),
    ("p4-psa-ecmp", "True", "False"),
    ("p4-pna-ipv4-forwarding", "True", "False"),
    ("p4-basic-example", "True", "False"),
    ("p4-basic-tunnel", "True", "False"),
    ("p4-basic-controller", "True", "False"),
    ("p4-l2-learning", "True", "False"),
    ("p4-controller-action-profile", "True", "False"),
    ("p4-calc", "True", "False"),
    ("p4-firewall", "True", "False"),
    ("p4-l3-router", "True", "False"),
    ("p4-link-monitoring", "True", "False"),
    ("p4-source-routing", "True", "False"),
    ("p4-ecn", "True", "False"),
    ("p4-mri", "True", "False"),
    ("p4-multicast", "True", "False"),
    ("p4-multicast --arch=3", "True", "False"),
    ("p4-queue-test", "True", "False"),
    ("p4-priority-queues", "True", "False"),
    ("p4-priority-queues --priority=0", "True", "False"),
    ("p4-codel --seconds=4", "True", "False"),
    ("p4-codel --aqm=none --seconds=4", "True", "False"),
    ("p4-codel --model=ns3 --seconds=4", "True", "False"),
    ("p4-red --seconds=4", "True", "False"),
    ("p4-red --ecn=0 --seconds=4", "True", "False"),
    ("p4-pifo-stfq", "True", "False"),
    ("p4-pifo-stfq --scheduler=strict", "True", "False"),
    ("p4-pifo-las --seconds=1", "True", "False"),
    ("p4-pifo-edf", "True", "False"),
    ("p4-pifo-hpfq", "True", "False"),
    ("p4-pifo-shaping", "True", "False"),
    ("p4-latency", "True", "False"),
    ("p4-ipv4-animation", "True", "False"),
    ("p4-custom-header-test", "True", "False"),
    ("p4-p2p-custom-header-test", "True", "False"),
    ("p4-topo-fattree", "True", "False"),
    ("p4-spine-leaf-topo --numFlows=10 --duration=2", "True", "False"),
    ("topo-fattree", "True", "False"),
    ("p4-benchmark --packets=2000", "True", "False"),
    ("p4-benchmark --topo=fattree --k=4 --ports=bridge --frameSize=1518 --load=0.1 --packets=100", "True", "False"),
    ("p4-v1model-ipv4-forwarding-bridge", "True", "False"),
    ("p4-v1model-ipv4-forwarding-bridge --channelType=csma", "True", "False"),
    ("p4-voq-fabric-integration", "True", "False"),
    ("p4-voq-fabric-priority", "True", "False"),
    ("p4-voq-fabric-throughput", "True", "False"),
]

python_examples = []
