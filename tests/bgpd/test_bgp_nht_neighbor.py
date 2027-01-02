# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNhtNeighbor(frrtest.TestMultiOut):
    program = "./test_bgp_nht_neighbor"


# the cases of test_bgp_nht_neighbor.c, in the order it runs them
CASES = [
    "a single-hop neighbor's route through a multihop neighbor",
    "a multihop neighbor starts beside a single-hop neighbor's route",
    "an internal route through a single-hop neighbor",
    "a VPN copy and its source, a single-hop neighbor's route",
    "the connected check ends for a neighbor on a connected route",
    "the instance's connected check ends while a neighbor waits",
    "each setting that says whether the route must be connected",
    "each of these settings on a session that is up",
    "the instance's connected check ends in an attempt",
    "the instance's connected check ends with many neighbors",
    "the instance's connected check ends in the commit that deletes neighbors",
    "a deleted neighbor points to no interface",
    "the connected route is lost in the round that ends the check",
    "a neighbor with automatic AS that is internal",
    "a neighbor with automatic AS that is external",
    "a neighbor behind a blackhole",
    "the route to a neighbor turns into a blackhole and back",
    "the same loss answered twice",
    "a loss while an incoming connection opens",
    "an incoming connection before the first start ends",
    "the hop limit of the open socket follows the AS of the neighbor",
    "a neighbor that turns external needs a connected route",
    "automatic AS beside a local AS",
    "a neighbor refuses the AS of our OPEN",
    "a neighbor with automatic AS refuses the AS of our OPEN",
    "a neighbor refuses both ASes",
    "only the OPEN of an incoming connection is refused",
    "a refusal comes after the next attempt has begun",
    "the neighbor's own connection is kept after a refusal on the other",
    "an OPEN that is refused after its AS was taken",
    "the OPEN of an incoming connection that is refused after its AS was taken",
    "the AS in use is that of the connection that is kept",
    "a local AS set since the accept stays",
    "our identifier in the OPEN of a neighbor with automatic AS",
    "the kernel refuses the hop limit of the neighbor's AS",
    "the next hop comes back in the round of the loop that starts",
    "the next hop comes back in an attempt: the next one has its whole time",
    "a neighbor is reachable again: the time between dials starts anew",
    "a neighbor's route flaps: one dial for each first wait",
    "a neighbor's dial is due without a route: the next route is a dial at once",
    "a neighbor's route is gone before the dial: the next one is a dial at once",
    "an idle neighbor is reachable again: the time between dials starts anew",
    "an idle neighbor's route flaps: one dial for each first wait",
    "an idle neighbor's dial is due without a route: the next route is a dial at once",
    "an idle neighbor's route is gone before the start: the next one is a dial at once",
    "a link-local neighbor asks before its interface is there",
    "a neighbor of a view",
]

for case in CASES:
    TestBgpNhtNeighbor.okfail(case)
