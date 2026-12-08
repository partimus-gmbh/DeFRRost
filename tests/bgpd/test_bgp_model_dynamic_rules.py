# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelDynamicRules(frrtest.TestMultiOut):
    program = "./test_bgp_model_dynamic_rules"


CASES = [
    "group: a range of a group that a neighbor with only it would be",
    "group: a password of 82 bytes at the group",
    "group: a member's own password does not count for the range",
    "group: local-as of the group is the instance's AS",
    "group: a role of the group on an internal session",
    "group: route-reflector-client of the group on an external session",
    "group: labeled unicast of the group beside unicast of neighbor-defaults",
    "group: ip-transparent of the group without a source",
    "group: a group no range names is not checked as a neighbor",
    "group: the group of a view's range on the view's AS",
    "group: the group of a tenant's range on the AS of l3vpn default",
    "not built: the maximum alone",
    "not built: a range of a view",
    "not built: a range of a tenant",
    "not built: a neighbor's refusal comes first",
]

for case in CASES:
    TestBgpModelDynamicRules.okfail(case)
