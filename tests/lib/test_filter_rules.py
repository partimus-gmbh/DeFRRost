# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestFilterRules(frrtest.TestMultiOut):
    program = "./test_filter_rules"


CASES = [
    "lengths: mask length <= ge <= le holds, each way it breaks is found, any has none",
    "acl: a zebra-style duplicate is found with the other's sequence, either way",
    "acl: another action is no duplicate",
    "acl: a cisco-style duplicate is found, other values are none",
    "acl: a mac duplicate is found",
    "acl: an ipv6 cisco-style entry is compared with its own list only",
    "plist: a duplicate is found with the other's sequence, it is no finding of the tree",
    "tree: the check of a whole tree finds the duplicates and the bad lengths, "
    "nothing else",
    "callbacks: bad lengths and a duplicate are refused with their texts, "
    "a good tree taken",
    "callbacks: an ipv6 cisco-style entry beside the ipv4 list of its name is taken",
    "callbacks: two entries that differ in a value one of them has are taken",
    "callbacks: an access-list whose name needs quoting is taken",
]

for case in CASES:
    TestFilterRules.okfail(case)
