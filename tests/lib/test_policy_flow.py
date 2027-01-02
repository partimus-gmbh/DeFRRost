# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyFlow(frrtest.TestMultiOut):
    program = "./test_policy_flow"


for what in (
    "what follows from each answer",
    "one statement of two entries, every way",
    "two statements of up to two entries",
    "the order of the deciders",
):
    TestPolicyFlow.okfail(what)
TestPolicyFlow.exit_cleanly()
