# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRouterRules(frrtest.TestMultiOut):
    program = "./test_zebra_router_rules"


CASES = [
    "schema: a tree that sets every node",
    "schema: an l3vpn's router that sets every node",
    "schema: an FPM server without address",
    "schema: a kernel table import of table 253",
    "schema: a kernel table import of table 252",
    "schema: a label block that ends below its start",
    "schema: a static LSP without nexthop",
    "schema: a pseudowire with one label",
    "schema: a pseudowire with the other label alone",
    "schema: a pseudowire device name of 16 characters",
    "schema: a pseudowire device name with a colon",
    "schema: a pseudowire device name of one dot",
    "schema: a pseudowire device name of two dots",
    "schema: resilience without its timers",
    "schema: a table import that names no route-map",
    "schema: a table range that ends below its start",
    "schema: a table range over the reserved tables",
    "schema: a table range that ends in the reserved tables",
    "schema: a table range that starts in the reserved tables",
    "schema: a zoned LSP nexthop",
    "schema: a label bound to two prefixes",
    "schema: a protodown reason bit of 32",
    "schema: an l3vpn's router ID 0.0.0.0",
    "schema: an l3vpn's IPv6 router ID ::",
    "schema: kernel routes in an install filter",
    "schema: ospf6 in an IPv4 install filter",
    "schema: ospf in an IPv6 nexthop filter",
    "schema: a filter of all protocols that names no route-map",
    "schema: a protocol's filter without route-map",
    "one model: frr-router alone",
    "one model: frr-router with a leaf at its default",
]

# the nodes of frr-zebra that count, in the order of the program's table
ZEBRA_NODES = [
    "ip-forwarding",
    "ipv6-forwarding",
    "workqueue-hold-timer",
    "zapi-packets",
    "import-kernel-table",
    "allow-external-route-update",
    "dplane-queue-limit",
    "nexthop-group resilience",
    "nexthop-group kernel-install",
    "nexthop-group kernel-install-protocol-only",
    "nexthop-group keep-time",
    "resolve-via-backup",
    "pbr-nexthop-resolve",
    "netlink-batch-tx-buffer",
    "protodown-reason-bit",
    "on-rib-process-script",
    "mpls static-lsp",
    "mpls fec-binding",
    "mpls global-label-block",
    "mpls dynamic-label-block",
    "mpls pseudowire",
    "ptm-enable",
    "route-map-delay",
    "fpm",
    "fpm server",
    "a leaf set to its default",
    "table-range of the default VRF",
]

for node in ZEBRA_NODES:
    CASES += [
        "one model: frr-zebra's %s alone" % node,
        "one model: frr-zebra's %s in one change" % node,
        "one model: frr-zebra's %s, then frr-router" % node,
        "one model: frr-router, then frr-zebra's %s" % node,
    ]

CASES += [
    "not counted: frr-zebra's debugs beside frr-router",
    "not counted: frr-zebra's router-id of the default VRF beside frr-router",
    "not counted: frr-router's containers written empty beside frr-zebra",
    "counted: frr-router's leaf set to its default beside frr-zebra",
    "not counted: the removal of frr-zebra's last setting beside frr-router",
]

# per VRF and setting, the l3vpn's router against frr-zebra's settings of the VRF
CASES += [
    "per VRF: an l3vpn's router that sets every node",
    "per VRF: router-id in both models in one change",
    "per VRF: router-id of frr-zebra, then of the l3vpn",
    "per VRF: router-id of the l3vpn, then of frr-zebra",
    "per VRF: router-id of two VRFs",
    "per VRF: router-id beside another setting of the VRF",
    "per VRF: ipv6-router-id in both models in one change",
    "per VRF: ipv6-router-id of frr-zebra, then of the l3vpn",
    "per VRF: ipv6-router-id of the l3vpn, then of frr-zebra",
    "per VRF: ipv6-router-id of two VRFs",
    "per VRF: ipv6-router-id beside another setting of the VRF",
    "per VRF: IPv4 resolve-via-default in both models in one change",
    "per VRF: IPv4 resolve-via-default of frr-zebra, then of the l3vpn",
    "per VRF: IPv4 resolve-via-default of the l3vpn, then of frr-zebra",
    "per VRF: IPv4 resolve-via-default of two VRFs",
    "per VRF: IPv4 resolve-via-default beside another setting of the VRF",
    "per VRF: IPv6 resolve-via-default in both models in one change",
    "per VRF: IPv6 resolve-via-default of frr-zebra, then of the l3vpn",
    "per VRF: IPv6 resolve-via-default of the l3vpn, then of frr-zebra",
    "per VRF: IPv6 resolve-via-default of two VRFs",
    "per VRF: IPv6 resolve-via-default beside another setting of the VRF",
    "per VRF: a protocol's IPv4 nexthop filter in both models in one change",
    "per VRF: a protocol's IPv4 nexthop filter of frr-zebra, then of the l3vpn",
    "per VRF: a protocol's IPv4 nexthop filter of the l3vpn, then of frr-zebra",
    "per VRF: a protocol's IPv4 nexthop filter of two VRFs",
    "per VRF: a protocol's IPv4 nexthop filter beside another setting of the VRF",
    "per VRF: the IPv6 nexthop filter of all protocols in both models in one change",
    "per VRF: the IPv6 nexthop filter of all protocols of frr-zebra, then of the l3vpn",
    "per VRF: the IPv6 nexthop filter of all protocols of the l3vpn, then of frr-zebra",
    "per VRF: the IPv6 nexthop filter of all protocols of two VRFs",
    "per VRF: the IPv6 nexthop filter of all protocols beside another setting of the VRF",
    "per VRF: a protocol's IPv4 install filter in both models in one change",
    "per VRF: a protocol's IPv4 install filter of frr-zebra, then of the l3vpn",
    "per VRF: a protocol's IPv4 install filter of the l3vpn, then of frr-zebra",
    "per VRF: a protocol's IPv4 install filter of two VRFs",
    "per VRF: a protocol's IPv4 install filter beside another setting of the VRF",
    "per VRF: the IPv4 install filter of all protocols in both models in one change",
    "per VRF: the IPv4 install filter of all protocols of frr-zebra, then of the l3vpn",
    "per VRF: the IPv4 install filter of all protocols of the l3vpn, then of frr-zebra",
    "per VRF: the IPv4 install filter of all protocols of two VRFs",
    "per VRF: the IPv4 install filter of all protocols beside another setting of the VRF",
    "per VRF: mpls-fec-nexthop-resolution in both models in one change",
    "per VRF: mpls-fec-nexthop-resolution of frr-zebra, then of the l3vpn",
    "per VRF: mpls-fec-nexthop-resolution of the l3vpn, then of frr-zebra",
    "per VRF: mpls-fec-nexthop-resolution of two VRFs",
    "per VRF: mpls-fec-nexthop-resolution beside another setting of the VRF",
    "per VRF: the l3vpn names the VRF by its vrf",
    "per VRF: an l3vpn with the name of a VRF and another vrf",
    "per VRF: the default l3vpn and frr-zebra's settings of the default VRF",
    "per VRF: an l3vpn with only a name beside frr-zebra's settings of its VRF",
    "per VRF: a change of only the l3vpn's vrf",
    "per VRF: the removal of only the l3vpn's vrf",
]

for case in CASES:
    TestZebraRouterRules.okfail(case)
