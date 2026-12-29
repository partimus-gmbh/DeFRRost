# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyCommunitySet(frrtest.TestMultiOut):
    program = "./test_policy_community_set"


for what in (
    "standard communities by number and by name",
    "large communities",
    "extended communities, typed, raw and without a value",
    "the four words beside a list and beside patterns",
    "pairs of patterns with every short row of values",
    "a pattern that does not compile is named",
    "the counts of the values, alone and beside a list",
):
    TestPolicyCommunitySet.okfail(what)
TestPolicyCommunitySet.exit_cleanly()
