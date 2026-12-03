# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_graceful.c adds to the program. None
# yet.
class TestBgpInstanceCfgRulesGraceful(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"
