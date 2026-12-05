# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_af_cfg_rules_redistribute.c adds to the program, in the order
# the program prints them.
class TestBgpAfCfgRulesRedistribute(frrtest.TestMultiOut):
    program = "./test_bgp_af_cfg_rules"


for case in [
    "redistribute table-direct rule: the main table",
    "redistribute table-direct rule: the local table",
    "redistribute table-direct rule: another table",
    "redistribute table-direct rule: the highest table",
    "ipv6 table-direct rule: another VRF, the main table",
    "ipv6 table-direct rule: another VRF, another table",
    "ipv6 table-direct rule: the default VRF, the main table",
    "ipv6 table-direct rule: the default VRF, the local table",
    "ipv6 table-direct rule: the default VRF, another table",
    "ipv6 table-direct set check: the default VRF",
    "ipv6 table-direct set check: the default VRF, the main table",
    "ipv6 table-direct set check: a VRF without an ID",
    "ipv6 table-direct set check: a VRF with an ID",
    "ipv6 table-direct unset check: the default VRF",
    "ipv6 table-direct unset check: the default VRF, the main table",
    "ipv6 table-direct unset check: a VRF without an ID",
    "maximum-paths set rule: unreachability before the limit",
    "maximum-paths set rule: unreachability within the limit",
    "maximum-paths set rule: above the limit",
    "maximum-paths set rule: at the limit",
    "maximum-paths unset rule: unreachability",
    "maximum-paths unset rule: another family",
    "nexthop prefer-global rule: a family without it",
    "nexthop prefer-global rule: a family with it",
    "upa originate-all set rule: another family",
    "upa originate-all set rule: unicast",
    "upa originate-all unset rule: not configured",
    "upa originate-all unset rule: configured",
    "maximum-paths set check: unreachability",
    "maximum-paths set check: above multipath_num",
    "maximum-paths set check: labeled-unicast at multipath_num",
    "maximum-paths unset check: unreachability",
    "maximum-paths unset check: unicast",
    "maximum-paths checks: multipath_num as it was",
    "nexthop prefer-global set check: IPv6 unicast",
    "nexthop prefer-global set check: IPv6 labeled-unicast",
    "nexthop prefer-global set check: IPv4 unicast",
    "nexthop prefer-global set check: IPv6 vpn",
    "nexthop prefer-global unset check: IPv6 multicast",
    "nexthop prefer-global unset check: IPv6 unreachability",
    "nexthop prefer-global set check: no instance",
    "nexthop prefer-global unset check: no instance",
    "upa originate-all set check: unicast",
    "upa originate-all set check: multicast",
    "upa originate-all unset check: configured",
    "upa originate-all unset check: configured in another afi",
    "upa originate-all unset check: nothing configured",
]:
    TestBgpAfCfgRulesRedistribute.okfail(case)
