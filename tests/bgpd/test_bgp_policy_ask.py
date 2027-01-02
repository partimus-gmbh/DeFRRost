# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyAsk(frrtest.TestMultiOut):
    program = "./test_bgp_policy_ask"


CASES = [
    "import",
    "allow-own-as",
    "export",
    "export of a reflected route",
    "conditional advertisement",
    "show of advertised routes",
    "path of the table",
    "to zebra",
    "route of this router",
    "default route",
    "suppressed by an aggregate",
    "SRv6 SID",
    "leak",
    "tenant into EVPN",
    "an entry for other families",
    "routes of ipv4-unicast",
    "routes of ipv6-unicast",
    "routes of ipv4-multicast",
    "routes of ipv6-multicast",
    "routes of ipv4-labeled-unicast",
    "routes of ipv6-labeled-unicast",
    "routes of ipv4-vpn",
    "routes of ipv6-vpn",
    "routes of l2vpn-evpn",
    "rules of ipv4-flowspec",
    "rules of ipv6-flowspec",
    "prefixes of ipv4-unreachability",
    "prefixes of ipv6-unreachability",
    "a name that names nothing",
    "the next hop of a leak",
    "the next hop of a flowspec rule",
    "which path a default route is made of",
    "the questions without a route",
    "what is said of the own AS",
    "the gateway IP of a route with the own AS",
    "a chain that can allow the own AS in any number",
    "nothing is held of what was allowed",
]

for case in CASES:
    TestBgpPolicyAsk.okfail(case)
