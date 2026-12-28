# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnVpnCopy(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_vpn_copy"


for rule in [
    "every combination of the facts",
    "every order of asks, holds and events",
    "every order of events",
    "found: a route that comes or changes does not ask",
    "found: a withdrawal does not ask",
    "found: a next hop does not ask",
    "found: an import that begins does not ask",
    "found: an import with other route targets does not ask",
    "found: an import whose route-map is defined does not ask",
    "found: a VRF that comes in the kernel does not ask",
    "found: the table that keeps all from now on does not ask",
    "found: a default instance made in a hold does not ask",
    "found: a default instance made outside of a hold does not ask",
    "found: a release compares the interest with that of the take",
    "found: a hold that asked for nothing walks",
    "found: an import that ends does not ask",
    "found: an import whose route-map goes does not ask",
    "found: a VRF that leaves the kernel does not ask",
    "found: the table that keeps all no longer does not ask",
]:
    TestBgpEvpnVpnCopy.okfail(rule)
