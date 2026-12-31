# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyNumberSet(frrtest.TestMultiOut):
    program = "./test_policy_number_set"


for what in (
    "every three ranges, at both ends of the numbers",
    "up to 400 ranges by chance",
    "the numbers that the registries set apart",
    "a set without members",
    "a set that is held by several",
    "two sets with the same numbers",
    "a range as it is read",
):
    TestPolicyNumberSet.okfail(what)
TestPolicyNumberSet.exit_cleanly()
