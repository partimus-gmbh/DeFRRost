# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraServicesStep(frrtest.TestMultiOut):
    program = "./test_zebra_services_step"


# the checks of the program, in the order it runs them
CASES = [
    "every fact decides as it should",
    "a backup may route in four of them",
]

for case in CASES:
    TestZebraServicesStep.okfail(case)
