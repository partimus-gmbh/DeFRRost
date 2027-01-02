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
    "local-as rule: the AS of the instance",
    "local-as rule: another AS",
]:
    TestBgpNeighborCfgRulesTransport.okfail(case)
