# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspf6PolicyStep(frrtest.TestMultiOut):
    program = "./test_ospf6_policy_step"


for case in (
    "a step for the policies, a hook for access lists alone",
    "two lists of an area are one task",
    "an instance that names no list has no task",
    "a prefix list that nothing names does nothing",
    "the list of an interface is for that interface, once",
    "a list of both an area and an interface is for both",
    "a route-map that arrives is for its redistribution",
    "a route-map that changes is for its redistribution",
    "a prefix list in the route-map is for the redistribution",
    "an access list that nothing names does nothing",
    "an access list of an area is one task",
    "lists that go are told like a change",
    "a route-map that goes takes the routes with it at once",
    "the redistribution still names it",
):
    TestOspf6PolicyStep.okfail(case)
TestOspf6PolicyStep.exit_cleanly()
