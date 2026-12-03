# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_graceful.c adds to the program.
class TestBgpInstanceCfgRulesGraceful(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


for case in [
    "no instance",
    "every instance is a helper",
    "the first instance restarts",
    "the second instance has it disabled",
    "every instance has a mode",
    "the flag is in place, every instance has a mode",
    "the process has a mode, every instance has a mode",
    "the flag is in place and the process has a mode",
]:
    TestBgpInstanceCfgRulesGraceful.okfail("mode of the process rule: %s" % case)

for mode in ["restarting", "disabled"]:
    for case in [
        "the process has no mode, no instance",
        "the process has no mode, every instance is a helper",
        "the process has no mode, the first instance restarts",
        "the process has no mode, every instance has a mode",
        "the process has no mode but another flag, "
        "the second instance has it disabled",
        "the process restarts, every instance has a mode",
        "the process has it disabled, every instance has a mode",
    ]:
        TestBgpInstanceCfgRulesGraceful.okfail(
            "%s mode of the process check: %s" % (mode, case)
        )

for form in [
    "graceful shutdown of an instance",
    "graceful shutdown removal of an instance",
]:
    for has in ["the process has it not", "the process has it"]:
        for kind in ["rule", "check"]:
            TestBgpInstanceCfgRulesGraceful.okfail("%s %s: %s" % (form, kind, has))

for kind in ["rule", "check"]:
    for case in [
        "no instance",
        "no instance has it",
        "the first instance has it",
        "the second instance has it",
        "every instance has it",
        "the process has it, every instance has it",
    ]:
        TestBgpInstanceCfgRulesGraceful.okfail(
            "graceful shutdown of the process %s: %s" % (kind, case)
        )
