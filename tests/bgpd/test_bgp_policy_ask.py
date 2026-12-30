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
    "a name that names nothing",
    "the next hop of a leak",
    "which path a default route is made of",
    "the questions without a route",
]

for case in CASES:
    TestBgpPolicyAsk.okfail(case)
