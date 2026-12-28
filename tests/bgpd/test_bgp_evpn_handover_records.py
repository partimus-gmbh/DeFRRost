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
