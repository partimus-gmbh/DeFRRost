# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestFilterRules(frrtest.TestMultiOut):
    program = "./test_filter_rules"


CASES = [
    "acl: a zebra-style duplicate is found, another action is none",
    "acl: a cisco-style duplicate is found, other values are none",
    "acl: an ipv6 cisco-style entry is compared with its own list only",
    "tree: the check of a whole tree finds the duplicate, nothing else",
    "callbacks: a duplicate is refused with its text, a good tree taken",
    "callbacks: an ipv6 cisco-style entry beside the ipv4 list of its name is taken",
    "callbacks: two entries that differ in a value one of them has are taken",
    "callbacks: an access-list whose name holds a quote is refused",
    "callbacks: a list that cannot be noted for lack of memory is refused",
    "callbacks: a list of thousands of entries is taken in time",
]

for case in CASES:
    TestFilterRules.okfail(case)
