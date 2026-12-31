# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyWalks(frrtest.TestMultiOut):
    program = "./test_bgp_policy_walks"


CASES = [
    "an IPv4 route received, the policy sets a color and accepts",
    "an IPv4 route received, the policy sets a color and rejects",
    "an EVPN route received, the policy sets a color and accepts",
    "an EVPN route received, the policy sets a color and rejects",
    "a network whose policy sets a color",
    "an EVPN network with a gateway and a policy",
    "a route redistributed, the policy sets a color and accepts",
    "a route redistributed, the policy sets a color and rejects",
    "an aggregate whose policy sets a color",
    "a default route by the table, the policy accepts",
    "a default route by the table, the policy rejects",
    "a default route without a condition, the policy accepts",
    "a default route without a condition, the policy rejects",
    "a show of the advertised routes with a policy that sets a color",
    "a refused route is shown as it came, in short",
    "a route installed through a policy that accepts",
    "a route installed through a policy that rejects",
    "a refused route is shown as it came, in detail",
    "the routes received, a refused one",
    "the routes received, a refused one beside that of another neighbor",
    "the routes received, two refused ones",
    "the routes received, an accepted one",
    "the routes received, an accepted one beside that of another neighbor",
    "the routes received, two accepted ones",
    "the routes received, one whose label the policy replaced",
    "the routes received, a refused one with a label",
    "the routes received, one of this router whose mark the policy took",
]

for case in CASES:
    TestBgpPolicyWalks.okfail(case)
