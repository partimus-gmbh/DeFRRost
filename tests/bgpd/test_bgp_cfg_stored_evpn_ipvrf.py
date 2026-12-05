# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_evpn_ipvrf.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredEvpnIpvrf(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


for case in [
    "evpn ipvrf, vrf route-target, one configured and one new",
    "evpn ipvrf, vrf route-target, the one configured",
    "evpn ipvrf, vrf route-target, a new one",
    "evpn ipvrf, vrf route-target removal, one not configured and the configured one",
    "evpn ipvrf, vrf route-target removal, one not configured",
    "evpn ipvrf, vrf route-target removal, the configured one",
]:
    TestBgpCfgStoredEvpnIpvrf.okfail(case)
