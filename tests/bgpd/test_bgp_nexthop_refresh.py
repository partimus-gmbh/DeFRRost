# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_nexthop_refresh.c, in the order the program prints them.
class TestBgpNexthopRefresh(frrtest.TestMultiOut):
    program = "./test_bgp_nexthop_refresh"


for case in (
    "an address comes and goes",
    "many addresses in one turn",
    "addresses that go and come back in one turn",
    "an address takes the place of another in one turn",
    "the instance is deleted before its sessions looked",
    "an update that was ready before the address changed",
    "an interface is freed in the turn its addresses go",
    "an interface is freed and another takes its name in one turn",
    "an interface outlives its device and ends with its configuration",
    "an interface moves to another VRF in the turn",
    "a configured interface moves to another VRF in the turn",
):
    TestBgpNexthopRefresh.okfail("%s: " % case)
