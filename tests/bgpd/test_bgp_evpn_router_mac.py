# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnRouterMac(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_router_mac"


for case in [
    "the address is the instance's, or the primary one",
    "at the address of its endpoint a route has the MAC written there",
    "without one it has what the devices of the tenant have",
    "the primary address has the configured MAC, else that of the SVI",
    "a primary address that is the tenant's endpoint has the MAC written there",
    "no route is without a router MAC",
    "with a MAC on each endpoint no router MAC has two addresses",
]:
    TestBgpEvpnRouterMac.okfail(case)
