# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnTenants(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_tenants"


# the cases of test_zebra_evpn_tenants.c, in the order it runs them
CASES = [
    "the VRFs of many tenants go",
    "the VRFs of many tenants come",
    "zebra ends with many tenants",
    "the SVI of one of many tenants goes down and up",
    "the VXLAN device of one of many tenants goes and comes",
    "zebra ends with many tenants and a full queue",
    "zebra ends with a full queue and keeps the routes",
    "queue: a VRF that ends alone takes its own",
    "queue: one VRF: the case ran to its end",
    "queue: the first VRF takes all of it when zebra ends",
    "queue: what a client left behind stays",
    "queue: all VRFs: the case ran to its end",
    "VRFs go: the end is told in front of the VRF's, at once",
    "VRFs go: nothing of the third one",
    "VRFs go: they come back and all serve",
    "VRFs go: the case ran to its end",
    "back within a turn: it serves in the new VRF",
    "back within a turn: a message without a change tells nothing",
    "back within a turn: the case ran to its end",
    "underlay: they serve over it",
    "underlay: all end in the turn it goes",
    "underlay: all are back with it",
    "underlay: the case ran to its end",
    "stop: every L3VNI ends in front of the first VRF",
    "stop: the case ran to its end",
    "every three events: a look at every tenant finds nothing left",
    "every three events: the case ran to its end",
]

for case in CASES:
    TestZebraEvpnTenants.okfail(case)

TestZebraEvpnTenants.onesimple("end.")
