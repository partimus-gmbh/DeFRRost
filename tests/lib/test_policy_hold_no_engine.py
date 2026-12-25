# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyHoldNoEngine(frrtest.TestMultiOut):
    program = "./test_policy_hold_no_engine"


TestPolicyHoldNoEngine.okfail("no engine: maps and lists made in one transaction apply")
TestPolicyHoldNoEngine.okfail(
    "no engine: the lists and a map they name edited together apply"
)
TestPolicyHoldNoEngine.okfail("no engine: the maps and lists deleted apply")
