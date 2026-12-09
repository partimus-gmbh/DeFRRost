# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_instance_life.c, in the order the program prints
# them.
class TestBgpInstanceLife(frrtest.TestMultiOut):
    program = "./test_bgp_instance_life"


MADE = [
    "the view V1 of AS 65010",
    "the l3vpn BLUE of AS 65001",
    "the view V3 of AS 65541 in dot notation",
    "the view V4 of AS 65541 in dot+ notation",
    "the view V5 of the reserved AS 65535",
    "the l3vpn V6 of the reserved AS 4294967295 in plain notation",
]

CASES = (
    [
        "router bgp, the default instance alone, marked and hidden by hand",
        "the setup of a default instance without a number",
        "router bgp 65001, a hidden default instance without a number",
        "no router bgp 65001, the instance of a VRF imports from another VRF",
        "router bgp 65001, the hidden default instance has that number",
        "the setup of a default instance hidden a second time",
        "router bgp 65002, the hidden default instance has another number",
        "a commit makes the default instance, no instance",
    ]
    + ["a commit makes %s beside the default instance" % what for what in MADE]
    + [
        "the setup of an instance with the mark of one that EVPN made",
        "a commit of the l3vpn GREEN of AS 65077 in dot notation, the VRF has a marked instance",
        "a commit without the view V1 ends it",
        "a commit without the l3vpn BLUE ends its instance",
        "a commit without the default instance, a marked VRF, a plain VRF, a marked VRF",
        "a commit without the default instance, the default instance alone",
        "a commit without the default instance, alone, a node in the VPN table by hand",
    ]
)

for case in CASES:
    TestBgpInstanceLife.okfail("%s: " % case)
