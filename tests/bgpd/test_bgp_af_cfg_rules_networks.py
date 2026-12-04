# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_af_cfg_rules_networks.c adds to the program, in the order
# the program prints them.
class TestBgpAfCfgRulesNetworks(frrtest.TestMultiOut):
    program = "./test_bgp_af_cfg_rules"


for case in [
    "network rd removal rule: no rd",
    "network rd removal rule: the rd",
    "network removal rule: none",
    "network removal rule: one",
    "network match rule: no index, no map",
    "network match rule: the index",
    "network match rule: another index",
    "network match rule: an index where none is",
    "network match rule: the map",
    "network match rule: another map",
    "network match rule: a map where none is",
    "network match rule: another index and another map",
    "network set rule: the index",
    "network set rule: none and none",
    "network set rule: another index",
    "network set rule: an index where none is",
    "network set rule: none where an index is",
    "aggregate summary rule: both",
    "aggregate summary rule: summary-only",
    "aggregate summary rule: suppress-map",
    "aggregate prefix rule: an IPv4 host",
    "aggregate prefix rule: an IPv4 prefix",
    "aggregate prefix rule: an IPv6 host, as typed",
    "aggregate prefix rule: an IPv6 prefix of 32 bits",
    "aggregate removal rule: none",
    "aggregate removal rule: one",
    "distance source removal rule: none",
    "distance source removal rule: none, the distance not looked at",
    "distance source removal rule: another distance",
    "distance source removal rule: the distance",
    "dampening rule: suppress below reuse",
    "dampening rule: suppress equal to reuse",
    "dampening rule: the defaults",
]:
    TestBgpAfCfgRulesNetworks.okfail(case)
