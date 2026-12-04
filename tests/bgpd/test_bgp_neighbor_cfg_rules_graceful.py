# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cfg_rules_graceful.c adds to the program, in
# the order the program prints them.
class TestBgpNeighborCfgRulesGraceful(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cfg_rules"


for case in [
    "role rule: external",
    "role rule: not external",
    "role check: an external neighbor",
    "role check: an internal neighbor",
    "role check: a neighbor of the confederation",
    "role check: a group without members",
    "role check: a group of external members",
    "role check: a group whose first member is internal",
    "role check: a group whose last member is internal",
    "discard rule: an attribute that is never ignored",
    "discard rule: an attribute only for eBGP",
    "discard rule: an attribute any neighbor ignores",
    "treat-as-withdraw rule: an attribute that is never ignored",
    "treat-as-withdraw rule: an attribute only for eBGP",
    "treat-as-withdraw rule: an attribute any neighbor ignores",
]:
    TestBgpNeighborCfgRulesGraceful.okfail(case)
