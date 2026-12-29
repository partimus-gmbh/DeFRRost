# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyRelease(frrtest.TestMultiOut):
    program = "./test_policy_release"


for what in (
    "nothing is in the set before the step",
    "a step finds in the set what was added, and nothing else",
    "nothing is in the set when it is over",
    "one step for all that was added, none for nothing",
    "what a step adds has a step of its own behind it",
    "an object does not go while it is in a set",
    "an object goes with its last holder when the set is over",
    "a place without a policy is in no set",
    "a later reader finds what all steps before it had, whatever ended since",
    "a later reader finds nothing else, and nothing twice",
):
    TestPolicyRelease.okfail(what)
TestPolicyRelease.exit_cleanly()
