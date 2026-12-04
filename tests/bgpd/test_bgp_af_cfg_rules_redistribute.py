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
]:
    TestBgpAfCfgRulesRedistribute.okfail(case)
