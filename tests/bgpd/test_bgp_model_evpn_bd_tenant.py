# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnBdTenant(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_bd_tenant"


# The cases in the order the program prints them.
for case in [
    "without a vrf, added after the L3VNI of default: linked to none",
    "without a vrf: its host resolves no gateway IP of vrf default",
    "without a vrf, added before the L3VNI of default: linked to none",
    "without a vrf, the L3VNI of default withdrawn: linked to none",
    "without a vrf, the L3VNI of default back: linked to none",
    "vrf default, added after its L3VNI: linked to it",
    "vrf default: its host resolves a gateway IP of vrf default",
    "vrf default, added before its L3VNI: linked to it",
    "vrf default, its L3VNI withdrawn: linked to none",
    "vrf default, its L3VNI back: linked to it",
    "vrf default taken by a commit, before zebra's add: linked to none",
    "vrf default taken by a commit, after zebra's add: linked to none",
    "vrf default given by a commit: linked to its L3VNI",
    "without a vrf, its SVI in RED: linked to none",
    "without a vrf and an SVI: live, linked to none",
    "RED's loses its SVI, one message names no SVI and the default VRF: one link ends",
    "RED's gets its SVI, one message names it and RED: one link is made",
    "RED's with its SVI in BLUE: linked to none",
    "RED's deleted by zebra: linked to none",
    "RED's L3VNI withdrawn: both its bridge domains linked to none, BLUE's stays",
    "RED's L3VNI back: both linked again",
    "moved to BLUE by a commit, before zebra's add: linked to none",
    "moved to BLUE, its SVI still in RED: linked to none",
    "moved to BLUE, its SVI in BLUE: linked to BLUE",
    "RED's instance ended by a commit: its bridge domain linked to none",
    "RED's instance made again: linked to it",
    "zebra again with the same state, the L3VNI first: no link changes",
    "zebra again with the same state, the bridge domain first: no link changes",
    "an L3VNI declared while zebra was away, its add before the bridge domain's: linked to none",
    "an L3VNI declared while zebra was away, the replay over: linked to it",
    "an L3VNI changed while zebra was away, the replay over: linked to it",
    "an L3VNI declared while zebra was away, added after the bridge domain: linked to it",
    "a gateway known locally, its bridge domain loses its SVI: unresolved at once",
    "a gateway known locally, its bridge domain gets its SVI: resolved at once",
    "a gateway known locally, RED's L3VNI withdrawn: unresolved at once",
    "a gateway known locally, RED's L3VNI back: resolved at once",
    "a gateway known locally, its subnet is in no bridge domain any more: unresolved at once",
    "the host is in another bridge domain than the subnet: no gateway",
    "the subnet is in the bridge domain of the host now: a gateway at once",
    "the host appears in the subnet's bridge domain: a gateway at once",
    "the subnet's bridge domain is deleted by zebra: no gateway at once",
    "one device of the route to a gateway goes down: a gateway still",
    "the last device of the route to a gateway goes down: no gateway",
    "a device is up again and zebra says nothing: a gateway at once",
    "the show of a gateway: the bridge domain of its subnet is not known yet",
    "the show of a gateway: what its host route is of is not known yet",
    "the show of a gateway: its route is a blackhole",
    "every sequence of messages: a gateway is looked at when its bridge domain changes",
    "RED's VRF back under another number, its SVI not seen in it yet: linked to none",
    "RED's VRF back under another number, its SVI seen under it: linked to RED",
    "each of two tenants has the Linux VRF of the other's name: linked by the vrf entry",
    "a VNI of an EVPN instance made again, before zebra's add: not live, linked to none",
    "a VNI of an EVPN instance made again, after zebra's add: linked to RED",
    "RED's instance ending (by hand): linked to none",
    "RED's VRF id leads to no instance (by hand): linked to RED by its name",
    "many tenants: each bridge domain linked to its own",
    "many tenants: an L3VNI's add visits no bridge domain of another",
    "many tenants: an L3VNI's add looks up the bridge domains of its tenant alike and no other",
    "many tenants: an L3VNI's add searches its instance once",
    "many tenants: an add that changes nothing searches no instance and changes no link",
    "many bridge domains: an L3VNI's add links them in their order",
    "many bridge domains: an L3VNI's add compares each once at most",
    "router MAC of an endpoint: announced exactly while a route can have it",
    "router MAC of an endpoint: each change of that asks for a gathering",
]:
    TestBgpModelEvpnBdTenant.okfail(case)
