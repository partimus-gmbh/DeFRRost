# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraPolicyStep(frrtest.TestMultiOut):
    program = "./test_zebra_policy_step"


for case in (
    "a protocol's map is one pass of its routes",
    "the maps of two protocols are one pass for each",
    "a map of two VRFs is one evaluation in each",
    "two maps of a VRF are one evaluation",
    "nothing goes through them again before the delay is over",
    "a delay set to zero evaluates nothing inside its commit",
    "behind it what waits goes once",
    "and never again",
):
    TestZebraPolicyStep.okfail(case)
TestZebraPolicyStep.exit_cleanly()
