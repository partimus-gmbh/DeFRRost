# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPathHopReaders(frrtest.TestMultiOut):
    program = "./test_bgp_path_hop_readers"


# The checks in the order the program prints them.
for check in [
    "every neighbor gets the next hop that the copy was given",
    "a gateway IP is an address that another router can reach",
    "every reader follows the source of the copy",
    "found: a route map leaves the next hop of the other family",
    "found: a setting leaves the next hop of the other family",
    "found: an IPv4 next hop goes with an IPv6 prefix as it is",
    "found: the next hop of an export map is told to nobody",
    "found: an import map without a next hop tells that of the source",
    "found: a map that sets both gives the one of the other family",
    "found: a map is taken for the one that set the next hop before it",
    "found: a map takes back that an earlier one accepts GRE",
    "found: a map that sets no address of its own gives one",
    "found: a link-local address is a gateway IP",
    "found: a gateway IP is of another family than the prefix",
    "found: the global address beside a link-local one is not taken",
    "found: the gateway IP is the next hop for others",
    "found: a copy whose source moves has no mark",
    "found: a copy whose source moves has the mark of a metric",
    "found: a move to another link is none",
    "found: another global address beside the same way is no move",
    "found: the copy of the copy has no mark",
    "found: the route at zebra does not look",
    "found: a route with several paths looks at the best one alone",
    "found: the IP prefix route does not look",
    "found: the neighbors do not look",
]:
    TestBgpPathHopReaders.okfail(check)
