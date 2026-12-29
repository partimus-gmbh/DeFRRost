# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyPrefixSet(frrtest.TestMultiOut):
    program = "./test_policy_prefix_set"


for what in (
    "one IPv4 entry of every length, type and bound",
    "one IPv6 entry of every length and type",
    "sets of prefixes that nest, both families in one set",
    "sets of 100000 entries",
    "a set, or a half of it, without entries takes nothing",
    "an entry that no length can match is refused",
    "the hits of an entry survive a new set",
    "the lowest number of an ordered list decides, as in a prefix-list",
    "the numbers and bounds of an ordered list at their ends",
    "an ordered list without entries takes everything, as a prefix-list does",
    "the hits of two ranges of one prefix go by their bounds",
):
    TestPolicyPrefixSet.okfail(what)
TestPolicyPrefixSet.exit_cleanly()
