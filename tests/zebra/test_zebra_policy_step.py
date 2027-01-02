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
    "the maps of IPv6 are asked for IPv6",
    "the map of a table import is asked again, no other",
    "the map of an import into the multicast table too",
    "beside the map of a protocol it is asked once",
    "a map of a protocol asks no import",
    "the map of an import that is over asks nothing",
    "a changed map that sets something is one warning for each use",
    "two of them are one for each map and use",
    "another map warns of nothing",
    "the name that a binding has evaluates nothing",
    "another name evaluates once",
    "the end of a name that it has not is none",
    "the end of its name evaluates once",
    "each change starts the delay again",
    "then both maps are asked",
    "nothing goes through them again before the delay is over",
    "a delay set to zero evaluates nothing inside its commit",
    "behind it what waits goes once",
    "and never again",
):
    TestZebraPolicyStep.okfail(case)
TestZebraPolicyStep.exit_cleanly()
