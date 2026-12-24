# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnBdImport(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_bd_import"


for case in [
    "a bridge domain that is new says that it waits",
    "it has none of the routes yet",
    "one walk serves all the bridge domains that wait",
    "each has the routes it has when they come after it",
    "none waits any more",
    "a bridge domain that is deleted waits no more",
    "a route that goes in the meantime is not imported",
    "a bridge domain that comes again gets its routes",
    "a route that is imported before and after stays in zebra",
    "one walk serves all the bridge domains with other route targets",
    "each keeps its routes",
    "a new route target brings the routes that came before",
    "the routes of one that goes leave at once",
    "and no others",
]:
    TestBgpEvpnBdImport.okfail(case)
TestBgpEvpnBdImport.onesimple("end.")
