# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_neighbor_cfg_rules_flags.c adds to the program, in
# the order the program prints them.
class TestBgpNeighborCfgRulesFlags(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cfg_rules"


for case in [
    "connected check rule: on an interface",
    "connected check rule: not on an interface",
    "capability match rule: both",
    "capability match rule: strict only",
    "capability match rule: override only",
    "capability match rule: neither",
    "extended-nexthop removal rule: on an interface",
    "extended-nexthop removal rule: not on an interface",
    "ip-transparent rule: no update-source",
    "ip-transparent rule: an update-source",
    "flag set check: disable-connected-check on an interface",
    "flag set check: disable-connected-check not on an interface",
    "flag set check: passive on an interface",
    "flag set check: strict beside override",
    "flag set check: override beside strict",
    "flag set check: strict alone",
    "flag set check: passive beside both",
    "flag set check: disable-connected-check on an interface beside both",
    "flag unset check: disable-connected-check on an interface",
    "flag unset check: disable-connected-check not on an interface",
    "flag unset check: strict beside override",
    "extended-nexthop removal check: on an interface",
    "extended-nexthop removal check: not on an interface",
    "ip-transparent check: no update-source",
    "ip-transparent check: an update-source",
]:
    TestBgpNeighborCfgRulesFlags.okfail(case)
