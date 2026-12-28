# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The rows of test_bgp_evpn_domain.c, in the order the program prints them.
class TestBgpEvpnDomain(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_domain"


CASES = [
    "declared: one object with its values",
    "declared: EVPN on",
    "an explicit default: the same object with the same values",
    "its transport disabled: the same object with its values, EVPN off",
    "its underlay without BGP: the same object with its values, EVPN off",
    "the VNI of a bridge domain changed on the same vpls: the new one held",
    "a bridge domain routed in a tenant: its vrf entry and Linux VRF held",
    "the tenant's Linux VRF changed: the new one held",
    "a link declared: its vrf entry, Linux VRF and L3VNI held",
    "the L3VNI of a link changed: the new one held",
    "a query longer than a legal name does not find one by its first characters",
    "renamed: the old name freed, the new one made",
    "renamed: the new one runs over the same instance",
    "undeclared: no domain",
    "EVPN on: the apply walks the tree once for each kind of declaration",
    "its transport disabled: the apply walks the tree once for each kind",
    "its underlay without BGP: the apply walks the tree once for each kind",
    "its default underlay instance running: on, in it",
    "its default underlay instance ending: off, its underlay BGP not running",
    "its default underlay instance no longer ending: on, in it",
    "its underlay instance of vrf UL running: off, not on in it",
    "its underlay instance of vrf UL ending: off, its underlay BGP not running",
    "terminate: no domain left",
]

for case in CASES:
    TestBgpEvpnDomain.okfail(case)
