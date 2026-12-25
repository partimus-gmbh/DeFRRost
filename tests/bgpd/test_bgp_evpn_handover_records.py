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
    "the shows as text",
    "every sequence of two events",
    "a long order of events at random",
    "each of 4000 EVIs says a change once",
    "the routes of 4000 EVIs",
]:
    TestBgpEvpnHandoverRecords.okfail(case)
TestBgpEvpnHandoverRecords.onesimple("end.")
