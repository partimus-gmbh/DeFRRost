# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelVpnRules(frrtest.TestMultiOut):
    program = "./test_bgp_model_vpn_rules"


CASES = [
    "helper: as2 65000:7 and as4 65000:7 are read as their own types",
    "helper: an ipv4 RD keeps its address in network byte order",
    "helper: no RD written is none",
    "helper: export-label auto, a number, and the route target sets",
    "export and import: export without an RD",
    "export and import: export with an RD only",
    "export and import: export with an RD and a route target, no label",
    "export and import: export with all three",
    "export and import: export with label auto",
    "export and import: import without a route target",
    "export and import: import with the export route target only",
    "export and import: import with a route target",
    "export and import: an RD, route targets and a label without the switches",
    "export and import: the switches written false",
    "export and import: export without an RD in a tenant",
    "base AS: a tenant leaks without a base instance",
    "base AS: a tenant leaks beside a base instance without an AS",
    "base AS: refused before the rule of export",
    "base AS: a tenant without leaking needs no base instance",
    "base AS: a tenant leaks beside the base instance",
    "base AS: the base instance's own leaking waits for its AS",
    "view: export-to-vpn in a view",
    "RD: the base instance and a tenant with one RD",
    "RD: two tenants with one RD, also without export",
    "RD: the two families of one instance share an RD",
    "RD: as2 and as4 of the same numbers are two RDs",
    "RD: of two shared RDs the lowest is named",
    "label: two tenants with one manual label",
    "label: the two families of one instance share a label",
    "label: label auto in two instances",
    "label: two instances with their own labels",
]

for case in CASES:
    TestBgpModelVpnRules.okfail(case)
