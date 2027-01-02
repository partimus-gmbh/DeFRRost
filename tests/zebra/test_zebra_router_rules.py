# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRouterRules(frrtest.TestMultiOut):
    program = "./test_zebra_router_rules"


CASES = [
    "schema: a tree that sets every node",
    "schema: a vrf entry's router that sets every node",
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
    "schema: a vrf entry's router ID 0.0.0.0",
    "schema: a vrf entry's IPv6 router ID ::",
    "schema: kernel routes in an install filter",
    "schema: ospf6 in an IPv4 install filter",
    "schema: ospf in an IPv6 nexthop filter",
    "schema: a filter of all protocols that names no route-map",
    "schema: a protocol's filter without route-map",
]

for case in CASES:
    TestZebraRouterRules.okfail(case)
