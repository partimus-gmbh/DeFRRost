# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cfg_rules_transport.c adds to the program, in
# the order the program prints them.
class TestBgpNeighborCfgRulesTransport(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cfg_rules"


for case in [
    "ebgp-multihop rule: on an interface",
    "ebgp-multihop rule: beside ttl-security",
    "ebgp-multihop rule: on an interface beside ttl-security",
    "ebgp-multihop rule: neither",
    "update-source rule: on an interface",
    "update-source rule: not on an interface",
    "interface rule: on an interface",
    "interface rule: not on an interface",
    "timers rule: holdtime 1",
    "timers rule: holdtime 2",
    "timers rule: holdtime 0",
    "timers rule: holdtime 3",
    "timers rule: holdtime 65535",
    "timers rule: keepalive 65536",
    "timers rule: holdtime 65536",
    "ttl-security rule: 2 hops on an interface",
    "ttl-security rule: 1 hop on an interface",
    "ttl-security rule: 254 hops not on an interface",
    "local-as rule: the AS of the instance",
    "local-as rule: another AS",
    "ebgp-multihop check: on an interface beside ttl-security",
    "ebgp-multihop check: beside ttl-security",
    "ebgp-multihop check: neither",
    "update-source set check: on an interface",
    "update-source set check: not on an interface",
    "update-source unset check: on an interface",
    "update-source unset check: not on an interface",
    "interface set check: on an interface",
    "interface set check: not on an interface",
    "interface unset check: on an interface",
    "interface unset check: not on an interface",
    "ttl-security check: 2 hops on an interface",
    "ttl-security check: 1 hop on an interface",
    "ttl-security check: 2 hops not on an interface",
    "ebgp-multihop check: a group with ttl-security",
    "ebgp-multihop check: a member with ttl-security",
    "ebgp-multihop check: a group without ttl-security",
    "local-as check: the AS of the instance",
    "local-as check: another AS",
]:
    TestBgpNeighborCfgRulesTransport.okfail(case)
