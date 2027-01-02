# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnRdNumbers(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_rd_numbers"


# The cases in the order the program prints them.
for case in [
    "bd200 is given the segment's number: bd200 has its route under it",
    "the segment then has its routes under another RD",
    "bd200 is given the segment's RD: bd200 has its route under it",
    "the segment then has its routes under another RD than bd200's",
    "the segment comes after bd200: bd200 has the number, the segment another",
    "a segment alone has the number its ESI gives",
    "EVI limit 1: the second part of a segment has the number its place gives",
    "the owner of the next number comes first: it has it, the other the one behind",
    "the owner of the next number comes last: the other gives way to it",
    "no router ID is known: no bridge domain has a route under 0.0.0.0",
    "no router ID is known: no RD is derived from a number",
    "no router ID is known: the segment has no route",
    "the first router ID: every route is there under it and none under 0.0.0.0",
    "another router ID: every route is there under it and none under the old one",
    "another router ID and EVI limit 1: the segment has two EAD per ES routes under it",
    "another router ID and EVI limit 1: nothing is left under the old one",
    "no tunnel address: the endpoint of both bridge domains is the router ID",
    "another router ID: it is the endpoint under the automatic RD",
    "another router ID: it is the endpoint under the configured RD",
    "no route names the old router ID",
    "no tunnel address and no router ID: no route of the automatic RD",
    "no tunnel address and no router ID: the configured RD has its route, endpoint 0.0.0.0",
    "the first router ID is the endpoint of both bridge domains",
    "the domain moved: nothing of the segment is left in the old instance",
    "the old instance is named for the segment: the new one has no route of it",
    "the new instance is named for the segment: it has the ES route",
    "a segment made after the move has its routes in the new instance",
    "a message of its end names the old instance: the segment stays in the new one",
    "the segment ends: no route is left",
    "the old instance ended: the segment has its ES route in the new one",
    "the segment ends after the old instance: no route of it is left",
    "many segments in the loop of bgpd: each has its ES route",
    "many segments in the loop of bgpd: their numbers do not come one by one",
    "zebra's replay is at its end: each segment has its ES route",
]:
    TestBgpModelEvpnRdNumbers.okfail(case)
