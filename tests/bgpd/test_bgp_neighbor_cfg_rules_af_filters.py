# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cfg_rules_af_filters.c adds to the program, in the
# order the program prints them.
class TestBgpNeighborCfgRulesAfFilters(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cfg_rules"


for case in [
    "distribute-list rule: a prefix-list",
    "distribute-list rule: no prefix-list",
    "prefix-list rule: a distribute-list",
    "prefix-list rule: no distribute-list",
    "distribute-list check: a prefix-list in the direction",
    "distribute-list check: a prefix-list in the other direction",
    "distribute-list check: a distribute-list in place",
    "distribute-list check: another direction value",
    "prefix-list check: a distribute-list in the direction",
    "prefix-list check: a distribute-list in the other direction",
    "prefix-list check: a prefix-list in place",
    "prefix-list check: another direction value",
]:
    TestBgpNeighborCfgRulesAfFilters.okfail(case)
