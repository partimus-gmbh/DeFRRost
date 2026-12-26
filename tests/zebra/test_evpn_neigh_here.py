# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNeighHere(frrtest.TestMultiOut):
    program = "./test_evpn_neigh_here"


CASES = [
    "a node without a segment: the list",
    "a port beside the segment: the list",
    "a port of the segment: the list",
    "a segment at another port makes no difference",
    "a node without a segment: traffic never takes the host away",
    "a port beside the segment: traffic never takes the host away",
    "a node without a segment: every way of the row",
    "a port beside the segment: every way of the row",
]

for case in CASES:
    TestEvpnNeighHere.okfail(case)
