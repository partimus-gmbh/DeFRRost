# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRouterRules(frrtest.TestMultiOut):
    program = "./test_zebra_router_rules"


CASES = [
    "schema: a tree that sets every node",
    "schema: an FPM server without address",
    "schema: a kernel table import of table 253",
    "schema: a label block that ends below its start",
    "schema: a static LSP without nexthop",
    "schema: a pseudowire with one label",
    "schema: a pseudowire with the other label alone",
    "schema: a pseudowire device name of 16 characters",
    "schema: resilience without its timers",
    "schema: a table import that names no route-map",
    "schema: a table range that ends below its start",
    "schema: a table range over the reserved tables",
    "schema: a table range that ends in the reserved tables",
    "schema: a table range that starts in the reserved tables",
    "schema: a zoned LSP nexthop",
    "schema: a label bound to two prefixes",
    "schema: a protodown reason bit of 32",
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

for case in CASES:
    TestZebraRouterRules.okfail(case)
