# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnLocalMacip(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_local_macip"


# the cases of test_bgp_evpn_local_macip.c, in the order it runs them
CASES = [
    "bd100 is live with its RD",
    "an IP added with the first MAC is advertised",
    "a delete of the IP with the second MAC takes the VNI's path",
    "and withdraws the global route of the first MAC",
    "an IP added with a host MAC is no SVI address",
    "added with an SVI MAC and the SVI flag it is an SVI address",
    "added with the host MAC again it is no SVI address",
    "bd100's Ethernet tag is 0",
    "a local MAC/IP route has the key of a prefix without a tag",
    "the local IMET route has the key of a prefix without a tag",
    "bd100 has an incarnation",
    "a bridge domain made after bd100 has a larger incarnation",
    "bd100 keeps its incarnation while its VNI goes and comes back",
    "bd100's local path names bd100 by kind and incarnation",
    "a path of another bridge domain incarnation is not bd100's",
    "a path of an Ethernet segment with bd100's number is not bd100's",
    "a withdrawn path of another incarnation stays withdrawn beside a new one",
    "a static path with a zeroed EVPN extra is a network",
    "a static path bd100 published is no network",
    "an Ethernet segment publishes its EAD per ES and EAD per EVI routes",
    "after an originator change the segment's tables hold no path under the old one",
    "its EAD per ES route goes to the new originator",
    "and bd100's EAD per EVI route of it too",
    "a deleted segment leaves no valid EAD per ES publication",
    "nor a valid EAD per EVI publication of bd100 for it",
    "the segment made again holds the only valid EAD per ES path",
    "bd100 has local routes of each type",
    "the MAC and the hosts wait for zebra's replay",
    "the IMET route does not",
    "nor does the EAD per EVI route",
    "the sweep takes the MAC and the host zebra did not send again",
    "and leaves the IMET and the EAD per EVI route",
    "a host that this zebra told stays when the segment is closed",
    "a replay that is not complete takes no host",
    "a segment that is closed takes its own hosts of the zebra before",
    "and no other ones",
    "a complete one takes them",
]

for case in CASES:
    TestBgpEvpnLocalMacip.okfail(case)
