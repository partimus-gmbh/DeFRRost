# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyAnswers(frrtest.TestMultiOut):
    program = "./test_policy_answers"


for what in (
    "the answers after each change of one statement",
    "what the kinds of conditions and actions answer",
    "a statement before its answers are made, without content, and in a circle",
    "the names and places of the entries, and each value freed once",
):
    TestPolicyAnswers.okfail(what)
TestPolicyAnswers.exit_cleanly()
