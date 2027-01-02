# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsTold(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_told"


# the cases of test_bgp_evpn_es_told.c, in the order it runs them
CASES = [
    "neither: nothing",
    "a next hop without an ES route",
    "an ES route without a next hop",
    "both",
    "every change between the four",
    "the ES route says something else",
    "the segment is single-active or not",
    "every order of five events",
    "found: only next hops are told",
    "found: the VTEP ends with its next hop",
    "found: a new zebra is told nothing",
    "found: a new zebra is told of next hops alone",
    "found: another preference is no news",
]

for case in CASES:
    TestBgpEvpnEsTold.okfail(case)
