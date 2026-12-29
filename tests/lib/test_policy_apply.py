# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyApply(frrtest.TestMultiOut):
    program = "./test_policy_apply"


for what in (
    "chains by chance against the words of the schema",
    "the chain of the manual",
    "ten calls behind each other, and one more",
    "a statement that calls itself ends",
    "a statement without content rejects",
):
    TestPolicyApply.okfail(what)
TestPolicyApply.exit_cleanly()
