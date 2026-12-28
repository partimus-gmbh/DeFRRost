# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnHandoverRecords(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_handover_records"


for case in [
    "the start",
    "a new path that is not valid is imported when it is",
    "a path of this node's new address says nothing",
    "a path of the router ID says nothing",
    "what is ignored is counted once for its octets",
    "one warning for the same route targets each time",
    "the end of a long wait is told when the last EVI goes too",
    "another number for the EVI, by preference",
    "another number for the EVI, with modulo",
    "another number for the EVI, with hrw",
    "another number for the EVI, one node for the port, with modulo",
    "another number for the EVI, one node for the port, with hrw",
    "another number for the EVI, with a range of them",
    "a replay that is not complete takes no host",
    "nor does the report of an earlier word",
    "the one of now takes those of the segment that the zebra before had told",
    "and no other ones",
    "a complete replay takes them",
    "a port that goes down says goodbye, with the question it opened with",
    "a second later its routes are gone",
    "so does a disabled segment",
    "a port that is back says nothing of a segment that stays disabled",
    "and nothing is there behind that second",
    "a port that is back within the second takes the goodbye's place",
    "and stays when the second is over",
    "it asks with a later number",
    "a VLAN that left and was seen closed says goodbye, the other one nothing",
    "it is back within the second",
    "its numbers go on",
    "one that nobody saw closed goes without a goodbye",
    "a VLAN that left is not back with the port",
    "and goes behind its second",
    "a VLAN that is not seen closed says that it is open",
    "and goes without a goodbye when the port was down for 3 s",
    "a report behind that brings none",
    "another RD ends the goodbye",
    "another address of this node ends it",
    "the end of an EVI whose port can be open ends its own alone",
    "the end of the segment ends all, of a VLAN that left before too",
    "the end of the VNI ends it",
    "the end of the transport's VRF ends a goodbye with the segment",
    "nor does it wait for a look at an EVI that was left out",
    "a port that nobody knows takes no goodbye back",
    "nor does one of a zebra that has not told all",
    "one that is known to be up does",
    "a goodbye goes behind its second, whoever knows the port",
    "and nothing comes for a port that nobody knows",
    "the route is there again with the port",
    "a port that is down with the next zebra too leaves the goodbye",
    "and it goes behind its second",
    "a port that is back brings a route that went behind its goodbye",
    "and of a node that has nothing new to say",
    "and of a VLAN that is new with a zebra",
    "and of one whose goodbye another RD ended",
    "a goodbye by one path, and open with no question by the other one: it waits",
    "a goodbye by each path: it opens at once",
    "the shows as text",
    "every sequence of two events",
    "a long order of events at random",
    "each of 4000 EVIs says a change once",
    "the routes of 4000 EVIs",
]:
    TestBgpEvpnHandoverRecords.okfail(case)
TestBgpEvpnHandoverRecords.onesimple("end.")
