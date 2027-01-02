# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnStoredRoutes(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_stored_routes"


CHECKS = [
    "a route does not take over the gateway before it",
    "the only gateway of an UPDATE ends with its route",
    "the first route of an UPDATE has no gateway",
    "the second one has its gateway",
    "the third one has its own",
    "a route without a gateway between them has none",
    "a gateway comes again",
    "a replay leaves each its gateway",
    "the gateways of an UPDATE end with its routes",
    "the last word of an UPDATE on a route counts",
    "a gateway the UPDATE takes back is gone",
    "two paths of a prefix keep each its gateway",
    "a route-map sets the gateway of the path",
    "without it the path has the gateway received",
    "a refused replay leaves the stored route",
    "the replay without the filter brings the path back",
    "a route over the maximum is refused with its gateway",
]
for check in CHECKS:
    TestBgpEvpnStoredRoutes.okfail(check)
