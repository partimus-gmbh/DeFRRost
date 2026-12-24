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
    "a walk in steps of one route brings every route",
    "a bridge domain that comes again during a walk gets its routes",
    "one that ends during a walk takes nothing from the others",
    "the routes of an RD go during a walk",
    "they come again during a walk",
    "all routes go during a walk",
    "the route targets change during a walk",
    "a route that goes while the route targets are others is gone",
    "and comes back",
    "the routes that no route target names leave in the middle of a commit",
    "one that moves while the route targets are others is there once",
    "and moves back",
    "one that is out of service does not wait for routes",
    "and gets none",
    "it gets them when it is in service again",
]:
    TestBgpEvpnBdImport.okfail(case)
TestBgpEvpnBdImport.onesimple("end.")
