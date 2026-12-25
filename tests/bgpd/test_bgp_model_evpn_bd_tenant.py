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
    "without a vrf, its SVI in RED: not live, linked to none",
    "without a vrf and an SVI: live, linked to none",
    "RED's loses its SVI, one message names no SVI and the default VRF: one link ends",
    "RED's gets its SVI, one message names it and RED: one link is made",
    "RED's with its SVI in BLUE: not live, linked to none",
    "RED's deleted by zebra: linked to none",
    "RED's L3VNI withdrawn: both its bridge domains linked to none, BLUE's stays",
    "RED's L3VNI back: both linked again",
    "moved to BLUE by a commit, before zebra's add: linked to none",
    "moved to BLUE, its SVI still in RED: not live, linked to none",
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
    "a gateway known locally, its bridge domain gets another SVI: unresolved at once",
    "zebra again, bd100's SVI is bd200's now, its add before the echo: bd200 has the SVI",
    "zebra again, bd100's SVI is bd200's now, its add before the echo: its host is a gateway",
    "two bridge domains with one SVI: the first has it",
    "the second one goes back to its own SVI: the first keeps its own",
    "the first one deleted by zebra: the second has the SVI and its host is a gateway",
    "two bridge domains change their SVIs: each has the other's",
    "every sequence of messages: an SVI is held by the first that has it",
    "every sequence of messages: a gateway behind an SVI is looked at when its holder changes",
    "RED's VRF back under another number, its SVI last seen under the old one: linked to none",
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
]:
    TestBgpModelEvpnBdTenant.okfail(case)
