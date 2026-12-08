# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyHoldListsOnly(frrtest.TestMultiOut):
    program = "./test_policy_hold_lists_only"


TestPolicyHoldListsOnly.okfail(
    "lists only: a prefix-list made reaches the add hook once"
)
TestPolicyHoldListsOnly.okfail(
    "lists only: a prefix-list deleted reaches the delete hook once, not found by lookup"
)
TestPolicyHoldListsOnly.okfail(
    "lists only: the prefix-list made again reaches the add hook once"
)
