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
    "remote-as: a range of a group without remote-as",
    "remote-as: removing remote-as from a group a range names",
    "remote-as: a number",
    "remote-as: internal",
    "remote-as: external",
    "remote-as: auto",
    "family: the group disables IPv4 unicast, the one family enabled by default",
    "family: neighbor-defaults disables IPv4 unicast",
    "family: the group enables IPv6 unicast beside IPv4 unicast disabled",
    "family: the group enables a family neighbor-defaults disables",
    "family: a view's group without a family",
    "bind-interface: of the group a range names",
    "bind-interface: of a member of the group",
    "prefix: link-local",
    "prefix: fe80::/10 itself",
    "prefix: IPv4-mapped",
    "prefix: a range that contains link-local addresses",
    "prefix: IPv4 with the first bytes of fe80::/10",
    "prefix: ::/0",
    "prefix: 0.0.0.0/0 without a password",
    "prefix: a range that covers a configured neighbor",
    "prefix: a range of a view that covers a neighbor of l3vpn default",
    "overlap: a range in a range of another group",
    "overlap: a range in a range of the same group, written first",
    "overlap: of several nested ranges, the first in address order",
    "overlap: IPv6",
    "overlap: in a tenant",
    "overlap: ranges side by side",
    "overlap: 0.0.0.0/0 beside ::/0",
    "shared: a range of a view in one of l3vpn default",
    "shared: a range of l3vpn default in one of a view",
    "shared: the same range in l3vpn default and a view",
    "shared: two views",
    "shared: l3vpn default and a view side by side",
    "shared: tenants overlap each other and l3vpn default",
    "shared: a tenant whose VRF does not exist",
    "not built: the maximum alone",
    "not built: a range of a view",
    "not built: a range of a tenant",
    "not built: a neighbor's refusal comes first",
]

for case in CASES:
    TestBgpModelDynamicRules.okfail(case)
