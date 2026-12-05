# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraServicesRules(frrtest.TestMultiOut):
    program = "./test_zebra_services_rules"


# the rows of zebra/zebra_services_model.c that are not built, in table order
NOT_BUILT = [
    "evpn/rt2-irb-model/send",
    "domain/evpn/rt2-irb-model/send",
    "domain/evpn/flooding",
    "domain/evpn/auto-route-target-format",
    "domain/evpn/mac-vrf-site-of-origin",
    "domain/evpn/resolve-gateway-ip",
    "domain/evpn/duplicate-address-detection",
    "domain/evpn/multihoming",
    "l3vpn/evpn/rt2-irb-model/send",
    "l3vpn/domain",
    "l3vpn/domain/evpn/l3vni",
    "l3vpn/domain/evpn/rd",
    "l3vpn/domain/evpn/route-target",
]
for family in ("ipv4", "ipv6"):
    for leaf in (
        "advertise",
        "export-route-map",
        "gateway-ip",
        "readvertise-evpn-routes",
        "originate-default-route",
    ):
        NOT_BUILT.append("l3vpn/domain/evpn/ip-prefix-routes/%s/%s" % (family, leaf))
NOT_BUILT += [
    "l3vpn/domain/evpn/advertise-primary-ip",
    "l3vpn/domain/evpn/rt2-irb-model/send",
    "l3vpn/vpls/domain/evpn/rd",
    "l3vpn/vpls/domain/evpn/route-target",
    "l3vpn/vpls/domain/evpn/flooding",
    "l3vpn/vpls/domain/evpn/advertise-subnet-prefix-route",
]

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
]
CASES += ["not built: %s" % row for row in NOT_BUILT]
CASES += [
    "not built: the default of the node's rt2-irb-model written itself",
    "not built: a leaf beside built ones in a bridge domain",
    "not built: the leaf is named, not the IP-VRF entry that holds it",
    "one domain: two domains",
    "one domain: two domains, each with a bridge domain of its own VNI",
    "one VNI: VNI 100 as a bridge domain and as an L3VNI",
    "one VNI: VNI 100 as a bridge domain of t2 and as the L3VNI of t1",
    "one VNI: VNI 4001 as the L3VNI of two tenants",
    "one VNI: VNI 100 as two bridge domains",
    "one VNI: an L3VNI other than the VNIs of the bridge domains is not built yet",
]

CASES += [
    "row: domain/evpn/duplicate-address-detection/detect is not built",
    "row: domain/evpn/resolve-gateway-ip is not built",
    "row: l3vpn/vpls/domain/evpn/advertise-subnet-prefix-route is not built",
    "row: l3vpn/vpls/domain/evpn/rd/auto-index is not built",
    "row: l3vpn/domain/evpn/rd/auto-index is not built",
    "auto-index: of a bridge domain's RD, refused until M1",
    "auto-index: of an IP-VRF's RD, not built",
    "order: three anycast sets with one MAC name the first two",
    "order: three anycast sets with one address name the first two",
    "order: three tenants on one VRF name the first two",
    "order: three bridge domains with one VNI name the first two",
]

CASES += [
    "order: three users of one value against their order name the first two",
]

CASES += [
    "legacy l3vni-id: a bridge domain's VNI that is a legacy l3vni-id",
    "legacy l3vni-id: an l3vpn's L3VNI that is a legacy l3vni-id of another VRF",
    "legacy l3vni-id: an l3vpn's L3VNI in a VRF with a legacy l3vni-id, by its effective VRF name",
    "legacy l3vni-id: disjoint VNIs and VRFs pass",
    "declared: the L3VNIs by effective VRF name, an l3vpn without one has none",
    "plan: a RED/BLUE swap with BLUE's VRF absent takes both back before RED's add",
    "plan: BLUE's VRF appears, its L3VNI is realized",
    "plan: nothing changed, nothing done",
    "plan: classic to model, the legacy L3VNI taken back before the service's add",
    "plan: model to classic, the legacy L3VNI back with its prefix-only",
    "plan: prefix-only changed alone is a filter change",
    "plan: the same VRF and VNI of another owner is taken back and realized again",
    "mode owned: a bridge domain's rd",
    "mode owned: an l3vpn's l3vni",
    "mode owned: the domain's DAD",
    "mode owned: a bridge domain's advertise-subnet-prefix-route",
    "mode owned: what zebra applies in every mode is none of it",
    "mode owned: the default of the node's rt2-irb-model is not written",
]

for case in CASES:
    TestZebraServicesRules.okfail(case)
