# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_instance_life.c, in the order the program prints
# them.
class TestBgpInstanceLife(frrtest.TestMultiOut):
    program = "./test_bgp_instance_life"


NO_INSTANCE = [
    "router bgp",
    "no router bgp",
    "no router bgp 65001",
    "no router bgp 65001 vrf BLUE",
    "no router bgp 65001 view V1 as-notation dot",
]

REFUSED = [
    "router bgp 65009",
    "router bgp 65011 view V1",
    "router bgp 65009 vrf BLUE as-notation dot",
    "router bgp 65010 vrf V1",
    "router bgp 65001 view BLUE",
    "router bgp 65535",
    "router bgp 4294967295 vrf BLUE",
    "router bgp 65040 vrf default",
]

MADE = [
    "router bgp 65010 view V1",
    "router bgp 65001 vrf BLUE",
    "router bgp 1.5 view V3",
    "router bgp 65541 view V4 as-notation dot+",
    "router bgp 65535 view V5",
    "router bgp 4294967295 vrf V6 as-notation plain",
    "router bgp 65030abc view V7",
]

# What a VRF holds the default instance with.
FACTS = [
    "imports IPv4 from the VPN table",
    "imports IPv6 from the VPN table",
    "exports IPv4 to the VPN table",
    "exports IPv6 to the VPN table",
    "exports IPv4 to a VRF",
    "exports IPv6 to a VRF",
    "advertises IPv4 unicast in EVPN",
    "advertises IPv4 unicast in EVPN with a gateway",
    "advertises IPv6 unicast in EVPN",
    "advertises IPv6 unicast in EVPN with a gateway",
]

CASES = (
    ["%s, no instance" % line for line in NO_INSTANCE]
    + [
        "router bgp and no router bgp, the instance of a VRF and no default instance",
        "router bgp 65001, no instance",
        "router bgp 65001, the default instance is there",
        "router bgp 65001, the attempt at a socket answers an error",
        "the stand-in of the socket, asked for the answer a case selects",
        "router bgp 65001, a listener of the default instance by hand",
        "router bgp 65001, a listener of another instance by hand",
        "router bgp, the default instance alone",
        "router bgp, the default instance alone, marked and hidden by hand",
        "router bgp, two instances",
        "no router bgp, two instances",
        "no router bgp, the default instance alone with an L3VNI by hand",
        "no router bgp, the default instance alone",
        "the setup of the refusals of router bgp",
    ]
    + ["%s, refused" % line for line in REFUSED]
    + [
        "router bgp 65009 from inside the default instance, and a command behind it",
        "the setup of the entries of router bgp",
        "router bgp 65001 as-notation dot, the default instance is there",
        "router bgp 0.65001 vrf default, the default instance is there",
        "router bgp 65010 view V1 as-notation dot+, the view is there",
        "router bgp 65001 vr BLUE, the instance of the VRF is there",
        "router bgp 65001 view default, a view with the name of the default VRF is made",
        "router bgp 65001 vrf BLUE from inside the default instance, and a command behind it",
        "the setup of the instances that are made",
    ]
    + ["%s, no instance of that name" % line for line in MADE]
    + [
        "the setup of an instance with the mark of one that EVPN made",
        "router bgp 65077 vrf GREEN as-notation dot, marked, another number",
        "router bgp 0.65077 vrf GREEN as-notation plain, marked, the same number",
        "router bgp 65078 view GREEN, marked, another number and another kind",
        "router bgp 65078 view GREEN, marked, the same number and another kind",
        "no router bgp 65009, no instance with that number",
        "no router bgp 65001 vrf NONE, no instance of that name",
        "no router bgp 65011 view V1, the view has another number",
        "no router bgp 65535, a reserved number",
        "no router bgp 65010 vi V1, the keyword not written out",
        "no router bgp 65010 view V1, an L3VNI by hand",
        "no router bgp 65001 vrf BLUE, an L3VNI by hand",
        "no router bgp 65001, an L3VNI by hand, the instance of the VRF marked",
        "no router bgp 65001 view default, the view with the name of the default VRF",
        "no router bgp 65010 vrf V1 as-notation dot, the view under the other keyword",
        "no router bgp 65001 view BLUE, the instance of the VRF under the other keyword",
        "no router bgp 65001 vr BLUE, the keyword not written out",
        "no router bgp 65001 vrf default, the instance of a VRF stays",
        "no router bgp 65010 view V1 from inside that view, and a command behind it",
        "no router bgp 65009 from inside the default instance, and a command behind it",
        "the setup of the VRF that holds the default instance",
    ]
    + ["no router bgp 65001, the VRF %s" % fact for fact in FACTS]
    + [
        "no router bgp 65001, the VRF has an L3VNI",
        "no router bgp 65001, a view with an L3VNI and VPN facts, a VRF without one that holds",
        "no router bgp 65001, a marked VRF, a VRF that holds, a marked VRF, a plain VRF",
        "no router bgp 65001 again, a VRF that holds, a marked VRF, a plain VRF",
        "no router bgp 65001, a VRF that holds no longer, a marked VRF, a plain VRF",
        "the setup of a default instance without a number",
        "router bgp, a hidden default instance and the instance of a VRF",
        "router bgp 65001, a hidden default instance without a number",
        "no router bgp 65001, the instance of a VRF imports from another VRF",
        "router bgp, the hidden default instance alone",
        "router bgp 65001, the hidden default instance has that number",
        "no router bgp, the default instance alone, a node in the VPN table by hand",
        "the setup of a default instance hidden a second time",
        "router bgp 65002, the hidden default instance has another number",
    ]
)

for case in CASES:
    TestBgpInstanceLife.okfail("%s: " % case)
