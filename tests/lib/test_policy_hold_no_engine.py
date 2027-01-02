# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyHoldNoEngine(frrtest.TestMultiOut):
    program = "./test_policy_hold_no_engine"


TestPolicyHoldNoEngine.okfail("no engine: policies and lists made in one transaction apply")
TestPolicyHoldNoEngine.okfail(
    "no engine: a list and a policy edited together apply"
)
TestPolicyHoldNoEngine.okfail("no engine: the policies and lists deleted apply")
