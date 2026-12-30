# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyWalks(frrtest.TestMultiOut):
    program = "./test_bgp_policy_walks"


CASES = [
    "an IPv4 route received, the map sets a color and accepts",
    "an IPv4 route received, the map sets a color and denies",
    "an EVPN route received, the map sets a color and accepts",
    "an EVPN route received, the map sets a color and denies",
    "a network whose map sets a color",
    "an EVPN network with a gateway and a map",
    "a route redistributed, the map sets a color and accepts",
    "a route redistributed, the map sets a color and denies",
    "an aggregate whose map sets a color",
    "a default route by the table, the map accepts",
    "a default route by the table, the map denies",
    "a default route without a condition, the map accepts",
    "a default route without a condition, the map denies",
    "a show of the advertised routes with a map that sets a color",
    "a refused route is shown as it came, in short",
    "a route installed through a map that accepts",
    "a route installed through a map that denies",
    "a refused route is shown as it came, in detail",
]

for case in CASES:
    TestBgpPolicyWalks.okfail(case)
