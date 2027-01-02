# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyReach(frrtest.TestMultiOut):
    program = "./test_policy_reach"


for what in (
    "every graph of four statements",
    "a graph of calls that come twice",
    "one long way of 100000 statements, and one long circle",
    "a graph without statements or without calls",
):
    TestPolicyReach.okfail(what)
TestPolicyReach.exit_cleanly()
