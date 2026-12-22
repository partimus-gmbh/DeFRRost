# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnStoredRoutes(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_stored_routes"


CHECKS = [
    "two paths of a prefix keep each its gateway",
    "a route-map sets the gateway of the path",
    "without it the path has the gateway received",
    "a refused replay leaves the stored route",
    "the replay without the filter brings the path back",
]
for check in CHECKS:
    TestBgpEvpnStoredRoutes.okfail(check)
