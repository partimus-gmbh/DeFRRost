# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNhtReaders(frrtest.TestMultiOut):
    program = "./test_bgp_nht_readers"


# the cases of test_bgp_nht_readers.c, in the order it runs them
CASES = [
    "MPLS forwarding on the interface of a next hop with one way",
    "MPLS forwarding on an interface of a next hop with two ways",
    "the BGP-LS prefix of a kept route whose next hop is lost",
    "the BGP-LS prefix of a withdrawn route that dampening keeps",
    "the IGP metric that an import map writes as the MED",
    "the IGP metric that an import map writes as the AIGP metric",
    "the IGP metric of an EVPN prefix route that an import map writes as the MED",
    "the IGP metric of an EVPN prefix route that an import map writes as the AIGP metric",
    "an import map that reads the metric, an EVPN prefix route beside a VPN route",
    "an import map that reads the metric, the route moves to an entry with an answer",
    "an import map that reads the metric, the route moves to an entry without an answer",
    "an import map that reads the metric, the route moves out of a lost next hop",
    "an import map that reads the metric, the route moves to a lost next hop",
    "an import with a next hop for others, the VPN route goes elsewhere",
    "an import with a next hop for others, the EVPN prefix route goes elsewhere",
]

for case in CASES:
    TestBgpNhtReaders.okfail(case)
