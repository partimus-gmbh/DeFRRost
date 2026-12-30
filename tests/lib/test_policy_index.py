# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyIndex(frrtest.TestMultiOut):
    program = "./test_policy_index"


for what in (
    "what is left out of every statement of three entries",
    "large statements by chance, before and after a list changes",
    "a list too long for the index is asked in place",
    "many long lists are all in the index",
    "the walk asks no entry that is left out, and the others once, in their order",
):
    TestPolicyIndex.okfail(what)
TestPolicyIndex.exit_cleanly()
