# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cfg_rules_lifecycle.c adds to the program, in
# the order the program prints them.
class TestBgpNeighborCfgRulesLifecycle(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cfg_rules"


for case in [
    "self rule: the local system",
    "self rule: another system",
    "dynamic rule: dynamic",
    "dynamic rule: configured",
    "interface or group rule: neither",
    "interface or group rule: found",
    "group found rule: not there",
    "group found rule: there",
    "interface name rule: a group's name",
    "interface name rule: a free name",
    "group name rule: an interface neighbor's name",
    "group name rule: a free name",
    "member name rule: no neighbor",
    "member name rule: a neighbor",
    "bind new rule: no AS",
    "bind new rule: an AS",
    "bind rule: not a member",
    "bind rule: not a member, a TTL conflict",
    "bind rule: a member of another group",
    "bind rule: a member of another group, a TTL conflict",
    "bind rule: a member of the group",
    "bind rule: a member of the group, a TTL conflict",
]:
    TestBgpNeighborCfgRulesLifecycle.okfail("lifecycle, %s" % case)
