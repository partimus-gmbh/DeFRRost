# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnBaseFate(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_base_fate"


# The checks in the order the program prints them.
for check in [
    "the decision is the table's for every input",
    "without an instance that runs EVPN there is no object",
    "an instance ends without an object published in it",
    "every reference is given back in the instance it was taken in",
    "the settings go back exactly where an instance runs on without EVPN",
    "the default instance runs exactly when vrf default has BGP",
    "an instance that goes on loses only what lost its owner",
    "the objects are those the configuration declares",
    "fault found: a move is asked before the end",
    "fault found: an instance that ends is kept",
    "fault found: only the Linux VRF of the underlay is compared",
    "fault found: settings written to an instance that ends",
    "fault found: the IP-VRF left out of the end of all",
    "fault found: all ends also where the instance is kept",
    "fault found: an L3VNI holds the default instance without the EVPN role",
    "fault found: an L3VNI holds the default instance only without the EVPN role",
]:
    TestBgpEvpnBaseFate.okfail(check)
