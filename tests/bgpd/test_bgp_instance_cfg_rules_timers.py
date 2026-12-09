# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_timers.c adds to the program, in
# the order the program prints them.
class TestBgpInstanceCfgRulesTimers(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


for holdtime in [0, 1, 2, 3, 4, 65535]:
    TestBgpInstanceCfgRulesTimers.okfail("timers rule: a holdtime of %d" % holdtime)

CASES = [
    (
        "establish wait rule",
        [
            "the two alike",
            "a shorter wait",
            "a longer wait",
            "both 0",
            "a wait and no update delay",
            "both 3600",
        ],
    ),
    (
        "update delay rule",
        [
            "the process has none",
            "the process has none, a longer wait",
            "the process has one",
            "the process has one, a longer wait",
            "the process has one, an update delay of 0",
        ],
    ),
    (
        "update delay removal rule",
        ["the process has none", "the process has one"],
    ),
    (
        "update delay check",
        [
            "the process has none",
            "the process has none, a longer wait",
            "the process has one",
            "the process has one, a longer wait",
        ],
    ),
    (
        "update delay removal check",
        ["the process has none", "the process has one"],
    ),
]

for kind, cases in CASES:
    for case in cases:
        TestBgpInstanceCfgRulesTimers.okfail("%s: %s" % (kind, case))
