# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsNoRole(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_no_role"


# The cases in the order the program prints them.
for case in [
    "the VXLAN transport disabled before both events, beside a default instance",
    "the VXLAN transport disabled between two events, beside a default instance",
    "the VXLAN transport disabled behind both events, beside a default instance",
    "the VXLAN transport disabled before both events, without a default instance",
    "the VXLAN transport disabled between two events, without a default instance",
    "the VXLAN transport disabled behind both events, without a default instance",
    "the domain gone before both events, beside a default instance",
    "the domain gone between two events, beside a default instance",
    "the domain gone behind both events, beside a default instance",
    "the domain gone before both events, without a default instance",
    "the domain gone between two events, without a default instance",
    "the domain gone behind both events, without a default instance",
    "the domain gone with the BGP of its underlay before both events, beside a default instance",
    "the domain gone with the BGP of its underlay between two events, beside a default instance",
    "the domain gone with the BGP of its underlay behind both events, beside a default instance",
    "the domain gone with the BGP of its underlay before both events, without a default instance",
    "the domain gone with the BGP of its underlay between two events, without a default instance",
    "the domain gone with the BGP of its underlay behind both events, without a default instance",
    "the instance ends behind EVPN, beside a default instance: its segment ends",
    "the new instance, beside a default instance: it has the segment told again",
    "the instance ends behind EVPN, without a default instance: its segment ends",
    "the new instance, without a default instance: it has the segment told again",
    "the instance ends that had the role meanwhile: the segment of ul stays up",
    "the segment goes, and its routes with it",
    "the new zebra tells the segment in ul2: ul has no route of it",
    "the old instance ends: the segment stays in ul2",
    "it goes, and its routes in ul2 with it",
]:
    TestBgpEvpnEsNoRole.okfail(case)
TestBgpEvpnEsNoRole.exit_cleanly()
