# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_process.c adds to the program, in
# the order the program prints them.
class TestBgpInstanceCfgRulesProcess(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


TestBgpInstanceCfgRulesProcess.okfail("default instance rule: one to use")
TestBgpInstanceCfgRulesProcess.okfail("default instance rule: none to use")
TestBgpInstanceCfgRulesProcess.okfail("local MAC check: a default instance")
TestBgpInstanceCfgRulesProcess.okfail("local MAC check: a hidden default instance")
TestBgpInstanceCfgRulesProcess.okfail("local MAC check: no default instance")
