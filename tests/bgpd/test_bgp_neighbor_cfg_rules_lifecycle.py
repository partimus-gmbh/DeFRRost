# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cfg_rules_lifecycle.c adds to the program, in
# the order the program prints them.
class TestBgpNeighborCfgRulesLifecycle(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cfg_rules"


for case in [
    "dynamic rule: dynamic",
    "dynamic rule: configured",
    "interface or group rule: neither",
    "interface or group rule: found",
    "group found rule: not there",
    "group found rule: there",
]:
    TestBgpNeighborCfgRulesLifecycle.okfail("lifecycle, %s" % case)
