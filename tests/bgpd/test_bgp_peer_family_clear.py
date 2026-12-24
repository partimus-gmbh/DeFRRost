# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPeerFamilyClear(frrtest.TestMultiOut):
    program = "./test_bgp_peer_family_clear"


RESTART_CHECKS = [
    "a restart, cleared %s, marks what was received",
    "a restart, cleared %s, leaves the copies",
    "the End-of-RIB after a restart, cleared %s, removes what was received",
    "the End-of-RIB after a restart, cleared %s, leaves the copies",
    "a restart that keeps EVPN alone, cleared %s, removes what was received",
    "a restart that keeps EVPN alone, cleared %s, leaves the copies",
]
CHECKS = (
    [
        "the begin of a refresh marks what was received",
        "the begin of a refresh leaves the copies",
        "the end of a refresh removes what was not sent again",
        "the end of a refresh leaves the copies",
        "a refresh leaves the other families",
    ]
    + [check % "alone" for check in RESTART_CHECKS]
    + [check % "in a batch" for check in RESTART_CHECKS]
    + [
        "the end of the family removes what was received",
        "the end of the family leaves the copies",
        "the end of the family leaves the other families",
        "the long-lived mark is on what was received",
        "the long-lived mark of the family is on no copy",
        "the long-lived mark of the EVPN routes is on their copies",
        "the long-lived mark of the EVPN routes is on nothing received",
        "the end of an EVPN refresh removes the copies",
        "the end of an EVPN refresh leaves what was received",
        "the end of the EVPN family removes the copies",
        "the end of the EVPN family leaves what was received",
        "the end of the session removes both",
        "the prefix count has what was received",
        "the prefix count stays without a next hop",
        "the prefix count stays with the next hop back",
        "the prefix count is without a route withdrawn beside a copy",
        "the prefix count has nothing after the end of the family",
        "the prefix count stays when the EVPN routes go",
    ]
)
VPN_CHECKS = [
    "a refresh of the unicast family leaves the imports",
    "the end of the unicast family leaves the imports",
    "the end of the VPN family leaves the imports of the copies",
]
for rib in [
    "IPv4 unicast",
    "IPv6 unicast",
    "IPv4 VPN",
    "IPv6 VPN",
    "IPv4 hosts",
    "IPv6 hosts",
]:
    for check in CHECKS + (VPN_CHECKS if "VPN" in rib else []):
        TestBgpPeerFamilyClear.okfail("%s: %s" % (rib, check))
