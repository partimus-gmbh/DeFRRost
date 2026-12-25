# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNhtPaths(frrtest.TestMultiOut):
    program = "./test_bgp_nht_paths"


# the cases of test_bgp_nht_paths.c, in the order it runs them
CASES = [
    "two swaps of one next hop and label, one resolved by a connected route",
    "two swaps of one next hop and label, one resolved by a policy of its color",
    "one swap of two routes with one next hop, color and label",
    "a route moves between two swaps",
    "a swap goes with its last route, the other one stays",
    "two swaps after a reconnection to zebra",
    "the show tells two swaps of one next hop and label apart",
    "the labels per next hop of one address that resolves apart",
    "a route whose new next hop is its own prefix, the one before answered",
    "a route whose new next hop is its own prefix, a label per next hop",
    "an import from a label to a SID that is its own prefix, the next hop answered",
    "a route whose new next hop is a link-local address, the one before lost",
]

for case in CASES:
    TestBgpNhtPaths.okfail(case)
