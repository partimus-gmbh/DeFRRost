# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnUnderlayEnd(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_underlay_end"


# The cases in the order the program prints them.
for case in [
    "the underlay's entry replaced: one full replay is asked",
    "the underlay's entry replaced: RED has no L3VNI until zebra adds it",
    "zebra's add gives RED its L3VNI",
    "the tunnel address of RED's L3VNI is one of the new instance",
    "it is none after zebra's delete",
    "the underlay's entry replaced: bd100 is not live until zebra adds it",
    "bd100 and RED's L3VNI both use the tunnel address of the new instance",
    "RED's L3VNI gone, the tunnel address stays for bd100",
    "the underlay's entry replaced while zebra is away: nothing is asked",
    "the underlay's entry replaced while zebra is away: RED has no L3VNI",
    "the entry replaced and another L3VNI for RED: one full replay is asked",
    "RED has neither L3VNI until zebra adds the new one",
    "zebra's delete of the old L3VNI and its add of the new one: RED has the new one",
    "it and bd100 use the tunnel address of the new instance",
    "the new L3VNI gone, the tunnel address stays for bd100",
    "the entry replaced by one without a router ID: RED has no L3VNI",
    "zebra's router ID makes nothing live",
    "RED's L3VNI and bd100 are live in the new instance then",
    "bd100's RD is of zebra's router ID",
    "the tunnel address stays for bd100 alone",
    "the BGP of vrf default removed, EVPN in fabric: the default instance ends",
    "RED keeps its L3VNI and bd100 stays live",
    "the BGP of vrf default back, EVPN stays in fabric with RED's L3VNI",
    "the BGP of vrf default removed and fabric replaced: the default instance ends",
    "the instance of spine runs EVPN then",
    "RED's L3VNI holds up a default instance that runs EVPN",
    "a commit without its BGP ends the L3VNI and then the default instance",
    "EVPN moved to another instance: the one that stays has none of the domain's settings",
    "the other one gets the domain's settings",
    "two entries exchange their Linux VRFs: an instance that ends gets no settings",
    "fabric's new instance gets the domain's settings",
    "the instance of other gets none",
]:
    TestBgpModelEvpnUnderlayEnd.okfail(case)
