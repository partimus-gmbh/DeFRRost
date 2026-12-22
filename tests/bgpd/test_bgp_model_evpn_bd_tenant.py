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
    "an L3VNI declared while zebra was away, its add: linked to it",
    "an L3VNI declared while zebra was away, the replay over: linked to it",
    "an L3VNI changed while zebra was away, the replay over: linked to it",
    "an L3VNI declared while zebra was away, added after the bridge domain: linked to it",
    "a VNI of an EVPN instance made again, before zebra's add: not live, linked to none",
    "a VNI of an EVPN instance made again, after zebra's add: linked to RED",
    "RED's instance ending (by hand): linked to none",
    "RED's VRF id leads to no instance (by hand): linked to RED by its name",
    "many tenants: each bridge domain linked to its own",
    "many tenants: an L3VNI's add visits no bridge domain of another",
]:
    TestBgpModelEvpnBdTenant.okfail(case)
