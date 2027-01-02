# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNhgResolved(frrtest.TestMultiOut):
    program = "./test_nhg_resolved"


# the cases of test_nhg_resolved.c, in the order it runs them
CASES = [
    "through an IPv4 downstream VNI nexthop: its tunnel source and named VRF",
    "through an IPv6 downstream VNI nexthop: its tunnel source and named VRF",
    "through an IPv4 mapped VTEP: the IPv4 tunnel source",
    "through a downstream VNI nexthop without a source: why it has none",
    "through a plain nexthop: no tunnel source, no named VRF",
]

for case in CASES:
    TestNhgResolved.okfail(case)
