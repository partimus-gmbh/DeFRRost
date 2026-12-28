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
    "a router ID without EVPN, beside a default instance: no route of the segment",
    "a router ID without EVPN, beside a default instance: the segment has it behind",
    "a router ID without EVPN, beside a default instance: the port comes up under it",
    "a router ID without EVPN, without a default instance: no route of the segment",
    "a router ID without EVPN, without a default instance: the segment has it behind",
    "a router ID without EVPN, without a default instance: the port comes up under it",
    "the router ID of the segment's instance changes, the role elsewhere: no route of it",
    "the router ID of the instance with the role changes: no route of another's segment",
    "the role comes back before the segment ends: its RD is right",
    "the segment goes, and its routes under the new router ID with it",
    "the role comes back with a new router ID: the RD is right",
    "the role leaves together with the old router ID: no route of the segment is left",
    "and it comes back: the RD is right",
    "the old instance ends, then the router ID changes: nothing of the segment is left",
    "both in one commit: nothing of the segment is left",
    "the VRF of the old instance goes ahead of it: nothing of the segment is left",
    "three segments, two of them of the old instance: they end, the third stays",
    "its instance ends, a peer holds the segment: it is down",
    "it comes back in ul2 as it was: its route is there",
    "its VRF and its instance end, a peer holds the segment: it is down",
    "it comes back in ul2 behind that: its route is there",
    "a message about a segment is taken whole before anybody is asked",
    "ul, the VXLAN transport disabled, a host of a peer: no segment",
    "ul, the host comes again meanwhile: no segment",
    "ul, the transport enabled: the host has its segment",
    "VRF default, the VXLAN transport disabled, a host of a peer: no segment",
    "VRF default, the host comes again meanwhile: no segment",
    "VRF default, the transport enabled: the host has its segment",
    "the transport and with it the site of origin goes: no segment",
    "hosts ahead of EVPN, beside a default instance: selected by their local segment",
    "EVPN goes, beside a default instance: the segment selects nothing any more",
    "EVPN comes back, beside a default instance: the segment selects again",
    "hosts ahead of EVPN, without a default instance: selected by their local segment",
    "EVPN goes, without a default instance: the segment selects nothing any more",
    "EVPN comes back, without a default instance: the segment selects again",
    "hosts of another site: selected by their local segment",
    "hosts of the own site: selected by their local segment",
    "hosts without a route target: selected by their local segment",
]:
    TestBgpEvpnEsNoRole.okfail(case)
TestBgpEvpnEsNoRole.exit_cleanly()
