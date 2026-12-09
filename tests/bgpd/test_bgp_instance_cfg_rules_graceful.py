# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_graceful.c adds to the program.
class TestBgpInstanceCfgRulesGraceful(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


for form in [
    "graceful shutdown of an instance",
    "graceful shutdown removal of an instance",
]:
    for has in ["the process has it not", "the process has it"]:
        for kind in ["rule", "check"]:
            TestBgpInstanceCfgRulesGraceful.okfail("%s %s: %s" % (form, kind, has))
