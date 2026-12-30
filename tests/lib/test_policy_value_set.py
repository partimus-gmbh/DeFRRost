# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyValueSet(frrtest.TestMultiOut):
    program = "./test_policy_value_set"


for what in (
    "every set of a few values and heads, every row of up to four values",
    "sets by chance, of each size",
    "lists and routes of 0 to 80 values, of each kind",
    "sets of 100000 values",
    "a set without members answers no",
    "a set of MAC addresses compares the whole address",
    "a builder is made for a size that values have, for no other",
):
    TestPolicyValueSet.okfail(what)
TestPolicyValueSet.exit_cleanly()
