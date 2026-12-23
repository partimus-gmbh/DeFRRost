# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNeighborRoutes(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_routes"


# The cases in the order the program prints them.
for case in [
    "two neighbors with a maximum of 2",
    "two paths, the neighbor takes one",
    "two paths, the neighbor takes one, no repeated UPDATE",
    "two paths, the neighbor takes one, the count",
    "two paths, the neighbor takes one, a maximum of 1",
]:
    TestBgpNeighborRoutes.okfail("neighbor routes, %s" % case)
