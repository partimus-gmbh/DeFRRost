# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpZebraSlotLate(frrtest.TestMultiOut):
    program = "./test_bgp_zebra_slot_late"


# the variants of test_bgp_zebra_slot_late.c, in the order it runs them
CASES = [
    "routes of other segments",
    "routes of other segments, this node wins a tie",
    "routes of other segments, three MACs",
    "a sync route",
    "a sync route, the other peer has another MAC",
    "a sync route of another MAC",
    "a proxy route",
    "a proxy route and an active one",
    "two sync routes with two MACs",
    "a sync route, the host at a port of no segment",
    "a static route",
    "a static route and a sync one",
    "a static route and a static host",
    "a static route of the segment",
]

for case in CASES:
    TestBgpZebraSlotLate.okfail(case)
