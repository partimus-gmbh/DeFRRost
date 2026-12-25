# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraVxlanSg(frrtest.TestMultiOut):
    program = "./test_zebra_vxlan_sg"


# the cases of test_zebra_vxlan_sg.c, in the order it runs them
CASES = [
    "two sessions ask, EVPN runs in the default VRF",
    "two sessions ask, EVPN runs in another VRF",
    "a session asks before EVPN runs",
    "two sessions ask before EVPN runs",
    "a group comes and goes beside a newer session that did not ask",
    "a session that did not ask ends, then a group comes",
    "the older of two that asked ends, then a group comes",
    "the newer of two that asked ends, then a group comes",
    "two instances share a source and a group",
    "two sources share a group",
    "the only source of a group is replaced",
    "a session that asks is told every group there is, and no other session is",
    "a group that comes or goes is told once to each session that asked",
    "a group that comes is told as (*,G) before its (S,G)",
    "a session that did not ask is told nothing",
    "a session that connects or ends and a move of EVPN tell nobody anything",
    "each message is an IPv4 source and group of the default VRF",
]

for case in CASES:
    TestZebraVxlanSg.okfail(case)
