# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraServicesStep(frrtest.TestMultiOut):
    program = "./test_zebra_services_step"


# the checks of the program, in the order it runs them
CASES = [
    "every goal",
    "a backup forwards in four of them",
    "without the setting nothing forwards",
    "the order of the objects",
    "every step",
    "the first object of a goal never waits",
    "only a node that serves has the addresses",
    "the entry never draws frames into the filter",
    "the filter goes behind the entry",
]

for case in CASES:
    TestZebraServicesStep.okfail(case)
