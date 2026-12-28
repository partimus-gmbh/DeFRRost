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
    "a tenant that is new waits as a bridge domain does",
    "and has none of the routes yet",
    "one walk serves all the bridge domains and tenants that wait",
    "each bridge domain has the routes it has when they come after it",
    "each tenant too",
    "no tenant waits any more",
    "tenants that zebra tells again keep their routes",
    "one walk serves all of them",
    "a tenant that ends has no routes at once",
    "and walks over no route of the others",
    "a tenant that is deleted waits no more",
    "a tenant's route that goes in the meantime is not imported",
    "a tenant that comes again waits again",
    "and gets its routes",
    "a tenant that is taken out of the configuration waits no more",
    "its successor gets its routes",
    "route targets that change while the tenants wait bring their routes",
    "the routes of a route target that goes leave with the commit",
    "one walk serves all the tenants with other route targets",
    "and they have their own",
    "a walk in steps brings the tenants every route",
    "a tenant that comes again during a walk gets its routes",
    "a tenant that ends during a walk takes nothing from the others",
    "the routes of a tenant go during a walk",
    "the routes of a tenant come again during a walk",
    "the tenants' route targets change during a walk",
    "they change there and back during a walk",
    "the first tenants wait for the others of their commit alone",
    "a walk right behind another one leaves more time than that took",
    "and not more than a second",
    "one that comes a while behind a walk waits no longer than the first",
    "and has its routes",
    "a domain that leaves in a walk and is back has all its routes",
    "a walk is on its way and two wait for the next",
]:
    TestBgpEvpnBdImport.okfail(case)
TestBgpEvpnBdImport.onesimple("end.")
