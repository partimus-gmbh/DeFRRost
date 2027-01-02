# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_graceful.c adds to the program.
class TestBgpInstanceCfgRulesGraceful(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


for case in [
    "the process has no mode, a helper",
    "the process has no mode, the instance restarts",
    "the process has no mode, the instance has it disabled",
    "the process has no mode, the mode of the instance is none",
    "the process has a mode, a helper",
    "the process has a mode, the instance restarts",
    "the process has a mode, the mode of the instance is none",
]:
    TestBgpInstanceCfgRulesGraceful.okfail(
        "mode of the process rule of one instance: %s" % case
    )
for case in ["no instance has a mode", "an instance has a mode"]:
    TestBgpInstanceCfgRulesGraceful.okfail(
        "mode of the process closing rule: %s" % case
    )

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

for case in [
    "neither has it",
    "the default instance has it",
    "the instance has it",
    "both have it",
    "the process has it",
]:
    TestBgpInstanceCfgRulesGraceful.okfail(
        "graceful shutdown of the process rule of one instance: %s" % case
    )
for case in ["no instance has it", "an instance has it"]:
    TestBgpInstanceCfgRulesGraceful.okfail(
        "graceful shutdown of the process closing rule: %s" % case
    )
for case in [
    "no instance",
    "no instance has it",
    "the first instance has it",
    "the second instance has it",
    "every instance has it",
    "the process has it, every instance has it",
]:
    TestBgpInstanceCfgRulesGraceful.okfail(
        "graceful shutdown of the process check: %s" % case
    )
