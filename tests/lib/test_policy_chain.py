# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyChain(frrtest.TestMultiOut):
    program = "./test_policy_chain"


for what in (
    "places that name the same policies in the same order hold one chain",
    "another policy, another order or one more is another chain",
    "a chain has the policies of its names, in order",
    "its text is the names",
    "a place keeps its chain while its policies come, change and go",
    "a chain is in the set of a commit when one of its policies is",
    "the hash is that of the names in order",
    "a policy does not go while a chain has it",
    "a chain goes with its last holder, and its policies with it",
    "no names are no chain",
):
    TestPolicyChain.okfail(what)
TestPolicyChain.exit_cleanly()
