# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisPolicyStep(frrtest.TestMultiOut):
    program = "./test_isis_policy_step"


for case in (
    "a step for the policies, a hook for access lists alone",
    "the lists of both levels of an area are one change of it",
    "the list of one level is a change of the area",
    "a prefix list that nothing names does nothing",
    "a prefix list that goes is told like a change",
    "an access list of a priority is a change of the area",
    "an access list that nothing names does nothing",
    "a route-map that arrives is for its redistribution alone",
    "a route-map and its new list are one change",
    "a prefix list in the route-map is for the redistribution",
    "two route-maps are for the redistribution of each, once",
    "a route-map that nothing names does nothing",
    "a route-map that goes is told like a change",
):
    TestIsisPolicyStep.okfail(case)
TestIsisPolicyStep.exit_cleanly()
