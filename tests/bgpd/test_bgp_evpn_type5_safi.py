# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnType5Safi(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_type5_safi"


# the cases of test_bgp_evpn_type5_safi.c, in the order it runs them
CASES = [
    "ipv4 unicast, best path: a source",
    "ipv4, best path: no other SAFI a source",
    "ipv4 unicast, gateway-ip: every path a source",
    "ipv4, gateway-ip: no other SAFI a source",
    "ipv6 unicast, best path: a source",
    "ipv6, best path: no other SAFI a source",
    "ipv6 unicast, gateway-ip: every path a source",
    "ipv6, gateway-ip: no other SAFI a source",
    "ipv4 vpn: a source",
    "ipv4 vpn advertised: unicast and multicast no source",
]

for case in CASES:
    TestBgpEvpnType5Safi.okfail(case)
