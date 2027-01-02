# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The program has no case of its own: the files of the groups add theirs
# (test_bgp_neighbor_cfg_rules_<group>.py).
class TestBgpNeighborCfgRules(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cfg_rules"
