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
    "built: the defaults of the node's rt2-irb-model written themselves",
    "built: the export route-map of each family beside the other leaves",
    "yang: an export route-map that names no route-map is refused",
    "endpoint: a domain with two, of both families",
    "endpoint: two with one address",
    "endpoint: a bridge domain and its tenant name one each",
    "endpoint: a bridge domain names one that is not there",
    "endpoint: a tenant names one that is not there",
    "endpoint: a tenant without an L3VNI names one",
    "endpoint: one without an address",
    "endpoint: the port zero",
    "endpoint: the port of one that writes none is 4789",
    "endpoint: 192.0.2.1, taken",
    "endpoint: 240.0.0.1, taken",
    "endpoint: 2001:db8::1, taken",
    "endpoint: fd00::1, taken",
    "endpoint: 0.0.0.0, refused",
    "endpoint: 255.255.255.255, refused",
    "endpoint: 127.0.0.1, refused",
    "endpoint: 169.254.1.1, refused",
    "endpoint: 224.0.0.5, refused",
    "endpoint: ::, refused",
    "endpoint: ::1, refused",
    "endpoint: fe80::1, refused",
    "endpoint: ff02::5, refused",
    "endpoint: ::ffff:10.0.0.1, refused",
    "one domain: two domains",
    "one domain: two domains, each with a bridge domain of its own VNI",
    "one VNI: VNI 100 as a bridge domain and as an L3VNI",
    "one VNI: VNI 100 as a bridge domain of t2 and as the L3VNI of t1",
    "one VNI: VNI 4001 as the L3VNI of two tenants",
    "one VNI: VNI 100 as two bridge domains",
    "VNIs: an L3VNI other than the VNIs of the bridge domains passes",
    "segment: an interface that is not named as the entry",
    "segment: a name of 15 characters, no device of it has to be there",
    "segment: a device can have a name that no entry can",
    "segment: two entries without an interface",
    "segment: two entries, each named as the interface of the other",
    "segment: one without its ESI",
    "segment: the ESI of zeros",
    "segment: the ESI of all ones",
    "segment: the ESI of all ones in capitals",
    "segment: an ESI of nine octets",
    "segment: an ESI of eleven octets",
    "segment: an interface name of 16 characters",
    "segment: an interface name with a slash",
    "segment: an interface name of two dots",
    "segment: one ESI at two entries, in the order of their names",
    "segment: one ESI in both cases of letters",
    "segment: one interface at two entries",
]

CASES += [
    "row: domain/evpn/duplicate-address-detection/detect is built",
    "row: domain/evpn/gateway-ip-resolution/mode is built",
    "row: l3vpn/domain/evpn/ip-prefix-routes/gateway-ip-resolution/mode is built",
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
    "vmac: every combination of the leaves of a vrrp set",
    "vmac: mac of an all-active and of an external-vrrp set",
    "vmac: no group, broadcast or zero MAC as unique/mac",
    "vmac: none as mac of an all-active set",
    "vmac: none as mac of an external-vrrp set",
    "vmac: none as mac of a vrrp set",
    "vmac: none as vrrp/ipv4/mac",
    "vmac: none as vrrp/ipv6/mac",
    "vmac: none as the own router MAC",
    "vmac: one family's MAC is the other's automatic one, a master per family",
    "vmac: the same with one master for both",
    "vmac: a MAC of the VRRP range with another group-id",
    "vmac: vrrp/ipv4/mac is the unique MAC",
    "vmac: vrrp/ipv6/mac is the unique MAC",
    "vmac: mac of a vrrp set is the unique MAC",
    "vmac: the address-less carrier has the unique MAC",
    "vmac: the carrier's automatic MAC is the unique MAC",
    "vmac: other MACs than the unique one",
    "vmac: vrrp/ipv4/mac is an all-active set's MAC",
    "vmac: vrrp/ipv6/mac is an external-vrrp set's MAC",
    "vmac: two vrrp sets with one MAC",
    "vmac: the address-less carrier has another set's MAC",
    "vmac: a vrrp set whose MACs no other set has",
]

CASES += [
    "underlay: no domain, the default VRF",
    "underlay: unset is refused, the leaf is mandatory",
    "underlay: the entry default named, the default VRF",
    "underlay: an entry without linux-vrf, the VRF of its name",
    "underlay: an entry with linux-vrf, that VRF",
    "underlay: a missing entry is refused",
    "underlay: an entry of type tenant is refused",
    "inventory: no tree, no instance",
    "inventory: no domain, no instance",
    "inventory: a vpls without a tenant is in no Linux VRF",
    "inventory: a vpls of the vrf entry default, the underlay, is not one without a tenant",
    "inventory: a vpls of the tenant RED",
    "inventory: the L3VNI of the vrf entry RED",
    "inventory: an l3vpn domain entry without l3vni has none of its own",
    "inventory: a vpls and a vrf entry of one name are two keys",
    "inventory: RED's Linux VRF set to BLUE, the vpls and the vrf entry follow",
    "inventory: unvalidated, a vpls whose tenant has no vrf entry is skipped",
    "inventory: unvalidated, a vpls domain entry without its VNI is skipped",
    "inventory: the endpoint of a bridge domain and of its tenant, every form",
    "irb: a bridge domain without irb has no irb node, defaults added",
    "irb: a bridge domain with irb has it",
    "standby-forwarding: the bridge domain's MACs are advertised by default",
    "standby-forwarding: mac-ip advertise enable",
    "standby-forwarding: a bridge domain in no domain",
    "standby-forwarding unset: mac-ip advertise disable",
    "standby-forwarding false: mac-ip advertise disable",
    "standby-forwarding: mac-ip advertise disable",
]

for case in CASES:
    TestZebraServicesRules.okfail(case)
