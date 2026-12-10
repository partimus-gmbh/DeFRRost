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
    "base AS: a tenant leaks without l3vpn default",
    "base AS: a tenant leaks beside l3vpn default without an AS, refused for that AS",
    "base AS: a tenant leaks beside l3vpn default without BGP",
    "base AS: refused before the rule of export",
    "base AS: a tenant without leaking needs no l3vpn default",
    "base AS: a tenant leaks beside l3vpn default",
    "base AS: the own leaking of l3vpn default needs its AS",
    "view: export-to-vpn in a view",
    "RD: l3vpn default and a tenant with one RD",
    "RD: two tenants with one RD, also without export",
    "RD: the two families of one instance share an RD",
    "RD: as2 and as4 of the same numbers are two RDs",
    "RD: of two shared RDs the lowest is named",
    "label: two tenants with one manual label",
    "label: the two families of one instance share a label",
    "label: label auto in two instances",
    "label: two instances with their own labels",
    "import helper: an entry names the VRF of the service it names",
    "import helper: default names the default VRF",
    "import helper: the key of an instance is its service's name, default too",
    "import helper: an instance is imported in the family that names it",
    "import helper: an l3vpn without BGP names no VRF",
    "instance import: l3vpn default imports from itself",
    "instance import: a tenant imports from itself",
    "instance import: an l3vpn without BGP",
    "instance import: a tenant imports l3vpn default",
    "instance import: l3vpn default imports a tenant",
    "instance import: two instances import each other",
    "importer: the importer exports to the VPN table",
    "importer: the importer imports from the VPN table",
    "importer: an importer that is no source writes an RD",
    "importer: an importer that is no source writes an export route target",
    "importer: the source has a label",
    "importer: the source writes its label allocation",
    "importer: the source has an export next hop",
    "importer: the source imports from the VPN table",
    "source RD: a source without an RD",
    "source RD: a source with its RD and export route target",
    "importer: the families are apart",
    "importer: the switches written false in an importer",
    "RD: a source's RD is an exporter's",
    "base AS: a tenant imports without l3vpn default",
    "view: import-from-instance in a view",
    "EVPN route next hop: both unset is source-instance",
    "EVPN route next hop: the entry unset takes the family's direct",
    "EVPN route next hop: the entry unset takes the family's source-instance",
    "EVPN route next hop: the entry's direct over the family unset",
    "EVPN route next hop: the entry's source-instance over the family unset",
    "EVPN route next hop: the entry's source-instance over the family's direct",
    "EVPN route next hop: the entry's direct over the family's source-instance",
    "EVPN route next hop: written in an importer",
    "EVPN route next hop: written in a family that imports nothing",
    "view: evpn-route-next-hop in a view",
]

for case in CASES:
    TestBgpModelVpnRules.okfail(case)
