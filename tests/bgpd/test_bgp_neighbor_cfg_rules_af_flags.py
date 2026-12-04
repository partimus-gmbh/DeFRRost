# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cfg_rules_af_flags.c adds to the program, in
# the order the program prints them.
class TestBgpNeighborCfgRulesAfFlags(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cfg_rules"


for case in [
    "af flag rule: route-reflector-client, not internal",
    "af flag rule: route-reflector-client, internal",
    "af flag rule: remove-private-AS, internal",
    "af flag rule: remove-private-AS, not internal",
    "af flag rule: remove-private-AS all, internal",
    "af flag rule: remove-private-AS replace-AS, internal",
    "af flag rule: remove-private-AS all replace-AS, internal",
    "af flag rule: as-override, internal",
    "af flag rule: as-override, not internal",
    "af flag rule: next-hop-self, internal",
    "af flag rule: next-hop-self, not internal",
    "af flag rule: order, route-reflector-client before remove-private-AS",
    "af flag rule: order, remove-private-AS before as-override",
]:
    TestBgpNeighborCfgRulesAfFlags.okfail(case)
