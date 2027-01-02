# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpBestPathOrder(frrtest.TestMultiOut):
    program = "./test_bgp_best_path_order"


# The cases in the order the program prints them.
for case in [
    "which path wins where only its source is left",
    "the route that came with ACCEPT_OWN",
    "the domain of this router's leak puts no route of the tenant in front",
    "a redistributed route and two neighbors, in every order",
    "the fewer domains before the distance",
    "the domains count in the table of a tenant alone",
    "which paths share the load",
    "every pair and triple, no option",
    "the order of insertion, no option",
    "the order of insertion, load sharing, no option",
    "every pair and triple, compare-routerid",
    "the order of insertion, compare-routerid",
    "the order of insertion, load sharing, compare-routerid",
    "every pair and triple, as-path ignore",
    "the order of insertion, as-path ignore",
    "the order of insertion, load sharing, as-path ignore",
    "every pair and triple, multipath-relax",
    "the order of insertion, multipath-relax",
    "the order of insertion, load sharing, multipath-relax",
    "every pair and triple, peer-type multipath-relax",
    "the order of insertion, peer-type multipath-relax",
    "the order of insertion, load sharing, peer-type multipath-relax",
    "every pair and triple, imported attributes",
    "the order of insertion, imported attributes",
    "the order of insertion, load sharing, imported attributes",
    "every pair and triple, MPLS over SRv6",
    "the order of insertion, MPLS over SRv6",
    "the order of insertion, load sharing, MPLS over SRv6",
    "every pair and triple, deterministic-med",
    "the order of insertion, deterministic-med",
    "the order of insertion, load sharing, deterministic-med",
    "every pair and triple, sessions down",
    "the order of insertion, sessions down",
    "the order of insertion, load sharing, sessions down",
    "every pair and triple, one session of each type down",
    "the order of insertion, one session of each type down",
    "the order of insertion, load sharing, one session of each type down",
    "every pair and triple, LLGR_STALE",
    "the order of insertion, LLGR_STALE",
    "the order of insertion, load sharing, LLGR_STALE",
    "every pair and triple, a domain id",
    "the order of insertion, a domain id",
    "the order of insertion, load sharing, a domain id",
    "every pair and triple, a domain id and load sharing across types",
    "the order of insertion, a domain id and load sharing across types",
    "the order of insertion, load sharing, a domain id and load sharing across types",
    "the paths of a MAC",
    "the paths of a MAC behind one segment, two by two",
    "the paths of an address, two MACs bound",
    "a VNI is no MPLS label",
    "the number of a VNI and the order of two paths",
]:
    TestBgpBestPathOrder.okfail("best path order, %s" % case)
