# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVpnOwnAs(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_own_as"


for case in [
    "each pair of events",
    "each planted fault is found",
    "receipt and a VRF answer a change differently",
    "a VRF begins to import behind the change",
    "the setting of a group",
    "the leaves at the neighbor and at its group",
    "the value of labeled unicast",
    "the setting of EVPN alone holds for a route by EVPN",
    "the local-as of an EVPN neighbor",
    "a local-as in front of the stored paths",
    "another local-as over stored paths",
    "the policy beside the setting and a local-as",
    "what a policy allowed stays with the route",
    "the policy beside the setting at every receipt",
    "the gateway IP of a route and the policy beside the setting",
    "what a policy allows holds in the VRFs too",
    "a route that is exported while the setting refuses it",
    "a session with another own AS over stored routes",
    "the versions of the setting come to their end",
    "a neighbor is made again",
    "a route that is held back comes again as it was",
]:
    TestBgpVpnOwnAs.okfail(case)
