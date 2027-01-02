# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraServicesRules(frrtest.TestMultiOut):
    program = "./test_zebra_services_rules"


# the rows of zebra/zebra_services_model.c that are not built, in table order
NOT_BUILT = []

CASES = [
    "table: every node of configuration below the EVPN parts is in exactly one row",
    "table: every row names a node of the schema in the EVPN parts",
    "yang: auto-discovery is gone from the domain",
    "table: every row that is not built has its case",
    "built: a tree that writes every built row",
    "built: the tree writes every built row",
    "built: the node's EVPN settings unset, with the default of rt2-irb-model",
    "built: a domain alone",
    "built: a bridge domain with only its VNI",
    "transport: a domain without a transport",
    "transport: a transport without a kind",
    "transport: the transport as a list of names",
    "transport: the VXLAN settings beside the transport",
    "transport: an empty vxlan is the transport, its admin-state enable",
    "transport: the admin-state below the vxlan transport",
    "transport: a tenant's L3VNI and a bridge domain's VNI in a VXLAN domain",
]
CASES += ["not built: %s" % row for row in NOT_BUILT]
CASES += [
    "built: the default of the node's rt2-irb-model written itself",
    "built: the export route-map of each family beside the other leaves",
    "yang: an export route-map that names no route-map is refused",
    "one domain: two domains",
    "one domain: two domains, each with a bridge domain of its own VNI",
    "one VNI: VNI 100 as a bridge domain and as an L3VNI",
    "one VNI: VNI 100 as a bridge domain of t2 and as the L3VNI of t1",
    "one VNI: VNI 4001 as the L3VNI of two tenants",
    "one VNI: VNI 100 as two bridge domains",
    "VNIs: an L3VNI other than the VNIs of the bridge domains passes",
]

CASES += [
    "row: domain/evpn/duplicate-address-detection/detect is built",
    "row: domain/evpn/resolve-gateway-ip is built",
    "row: vpls/domain/evpn/advertise-subnet-prefix-route is built",
    "row: vpls/domain/evpn/rd/auto-index is built",
    "row: l3vpn/domain/evpn/rd/auto-index is built",
    "auto-index: of a bridge domain's RD, built",
    "auto-index: of an IP-VRF's RD",
    "order: three anycast sets with one MAC name the first two",
    "order: three anycast sets with one address name the first two",
    "order: three bridge domains with one VNI name the first two",
]

CASES += [
    "order: three users of one value against their order name the first two",
]

CASES += [
    "legacy l3vni-id: a bridge domain's VNI that is a legacy l3vni-id",
    "legacy l3vni-id: a vrf entry's L3VNI that is a legacy l3vni-id of another VRF",
    "legacy l3vni-id: a vrf entry's L3VNI in a VRF with a legacy l3vni-id, by its Linux VRF",
    "legacy l3vni-id: disjoint VNIs and VRFs pass",
    "declared: the L3VNIs by Linux VRF, a vrf entry without one has none",
    "plan: a RED/BLUE swap with BLUE's VRF absent takes both back before RED's add",
    "plan: BLUE's VRF appears, its L3VNI is realized",
    "plan: nothing changed, nothing done",
    "plan: classic to model, the legacy L3VNI taken back before the service's add",
    "plan: model to classic, the legacy L3VNI back with its prefix-only",
    "plan: prefix-only changed alone is a filter change",
    "plan: the same VRF and VNI of another owner is taken back and realized again",
    "mode owned: a bridge domain's rd",
    "mode owned: a vrf entry's l3vni",
    "mode owned: the domain's DAD",
    "mode owned: a bridge domain's advertise-subnet-prefix-route",
    "mode owned: the domain's underlay-vrf",
    "mode owned: what zebra applies in every mode is none of it",
    "mode: every built row, the node's rt2-irb-model first",
    "mode owned: the default of the node's rt2-irb-model is not written",
    "underlay: no domain, the default VRF",
    "underlay: unset is refused, the leaf is mandatory",
    "underlay: the entry default named, the default VRF",
    "underlay: an entry without linux-vrf, the VRF of its name",
    "underlay: an entry with linux-vrf, that VRF",
    "underlay: a missing entry is refused",
    "underlay: an entry of type tenant is refused",
    "inventory: no tree, no instance",
    "inventory: no domain, no instance",
    "inventory: a vpls without a tenant, in the default VRF",
    "inventory: a vpls of the vrf entry default, the underlay, is not one without a tenant",
    "inventory: a vpls of the tenant RED",
    "inventory: the L3VNI of the vrf entry RED",
    "inventory: an l3vpn domain entry without l3vni has no instance",
    "inventory: a vpls and a vrf entry of one name are two keys",
    "inventory: RED's Linux VRF set to BLUE, the vpls and the vrf entry follow",
    "inventory: unvalidated, a vpls whose tenant has no vrf entry is skipped",
    "inventory: unvalidated, a vpls domain entry without its VNI is skipped",
    "irb: a bridge domain without irb has no irb node, defaults added",
    "irb: a bridge domain with irb has it",
]

for case in CASES:
    TestZebraServicesRules.okfail(case)
