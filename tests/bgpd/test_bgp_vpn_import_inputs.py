# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVpnImportInputs(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_import_inputs"


for case in [
    "each pair of events, each state of the maps",
    "each planted fault is found",
    "a neighbor's routes become long-lived stale",
    "a neighbor joins the permitted group",
    "a neighbor leaves the permitted group",
    "a neighbor changes to another group",
    "the default local preference is set",
    "the default local preference is unset",
    "the group and the default local preference in one commit",
    "the selection of the VPN table asks no import",
    "a route of a neighbor while the loopback is down",
    "an accept-own route loses its instance while the loopback is down",
    "a route of vrf default while the loopback is down",
    "ACCEPT_OWN left by the policy: the source",
    "ACCEPT_OWN left by the policy: the RD changes",
    "ACCEPT_OWN left by the policy: the route-target",
    "ACCEPT_OWN taken off by the policy: the source",
    "ACCEPT_OWN taken off by the policy: the RD changes",
    "ACCEPT_OWN taken off by the policy: the route-target",
    "the encapsulation of a neighbor with accept-own changes",
    "the label of an export while only the import is asked",
    "the label of an export that is installed again",
    "the label of a single route that is exported",
    "a next hop answers while the loopback is down",
    "a next hop answers while the device of the VRF is down",
]:
    TestBgpVpnImportInputs.okfail(case)
