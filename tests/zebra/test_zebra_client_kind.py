# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraClientKind(frrtest.TestMultiOut):
    program = "./test_zebra_client_kind"


KINDS = [
    "EVPN state",
    "questions about next hops",
    "VRRP sets",
    "opaque registrations",
    "SR policies",
    "MPLS entries",
    "labels of VRFs",
    "PBR rules",
    "PBR iptable rules",
    "PBR set entries",
    "PBR sets",
    "tc filters",
    "tc classes",
    "tc qdiscs",
    "pseudowires",
    "labels asked for a prefix",
    "label ranges",
    "table ranges",
    "SRv6 SIDs",
    "SRv6 locator chunks",
    "BFD requests",
    "router advertisements",
    "ports held down",
    "unicast routes",
    "routes of another SAFI",
    "next-hop groups",
]

FAULTS = [
    "by protocol",
    "by protocol and instance",
    "the first sayer stays",
    "words stay",
    "own number alone",
    "a record keeps nothing",
    "a record keeps all",
    "the label session takes all",
    "a failure stops the walk",
]

for kind in KINDS:
    TestZebraClientKind.okfail("every order, " + kind)
TestZebraClientKind.okfail("the walks reached more than a few states")
for fault in FAULTS:
    TestZebraClientKind.okfail("a fault is found, " + fault)
TestZebraClientKind.okfail("an object and its answers, every order")
