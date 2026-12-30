# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspf6PolicyStep(frrtest.TestMultiOut):
    program = "./test_ospf6_policy_step"


for case in (
    "a step for the policies, a hook for access lists",
    "two lists of an area are one task",
    "an instance that names no list has no task",
    "a prefix list that nothing names does nothing",
    "the list of an interface is for that interface, once",
    "a list of both an area and an interface is for both",
    "a policy that arrives is for its redistribution",
    "a policy that changes is for its redistribution",
    "a prefix list in the policy is for the redistribution",
    "an access list that nothing names does nothing",
    "an access list of an area is one task",
    "lists that go are told like a change",
    "a policy that goes takes the routes with it at once",
    "the redistribution still names it",
    "default: a policy that arrives originates it",
    "default: a policy that changes gives it other values",
    "default: a policy that rejects it takes it away",
    "default: a policy that accepts it again",
    "default: a policy that goes takes it away at once",
):
    TestOspf6PolicyStep.okfail(case)
TestOspf6PolicyStep.exit_cleanly()
