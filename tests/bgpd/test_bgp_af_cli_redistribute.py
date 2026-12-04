# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_af_cli_redistribute.c adds to the program, in the order the
# program prints them.
class TestBgpAfCliRedistribute(frrtest.TestMultiOut):
    program = "./test_bgp_af_cli"


CASES = [
    "the fixture without a redistribution",
    "redistribute connected",
    "redistribute connected given twice",
    "redistribute connected with a route-map in place",
    "redistribute connected in the router node",
    "redistribute connected in the router node, given in IPv4 unicast first",
    "redistribute connected in RED",
    "redistribute connected in RED given twice",
    "no redistribute connected in RED",
    "redistribute connected in RED, given in the default instance first",
    "redistribute connected in the router node of RED",
    "redistribute connected route-map RM",
    "redistribute connected route-map RM given twice",
    "redistribute connected route-map RM with a metric in place",
    "redistribute connected route-map RM with another route-map in place",
    "redistribute connected route-map RM in the router node of RED",
    "redistribute connected metric 10",
    "redistribute connected metric 10 given twice",
    "redistribute connected metric 0 with the metric 10 in place",
    "redistribute connected route-map RM metric 10",
    "redistribute connected route-map RM metric 10 after the other order",
    "redistribute connected metric 10 route-map RM",
    "redistribute connected metric 10 route-map RM given twice",
    "redistribute ospf 1",
    "redistribute ospf 1 given twice",
    "redistribute ospf 1 in the router node",
    "redistribute table 100",
    "redistribute table-direct 100",
    "redistribute table-direct 100 given twice",
    "redistribute table-direct 254",
    "redistribute table-direct 255 in the router node",
    "redistribute table-direct 100 in RED",
    "redistribute ospf 1 in RED, given in the default instance first",
    "no redistribute ospf 1 in RED, given in both instances",
    "redistribute ospf 1 after its removal in RED",
    "redistribute ospf 1 route-map RM in RED, given in the default instance first",
    "redistribute ospf 1 route-map RM",
    "redistribute table 100 route-map RM in the router node",
    "redistribute ospf 1 metric 10",
    "redistribute ospf 1 route-map RM metric 10",
    "redistribute ospf 1 metric 10 route-map RM",
    "redistribute table-direct 100 metric 10 route-map RM given twice",
    "redistribute table-direct 254 route-map RM",
    "redistribute table-direct 254 metric 10",
    "redistribute table-direct 255 route-map RM metric 10",
    "redistribute table-direct 255 metric 10 route-map RM",
    "no redistribute connected route-map OTHER with RM in place",
    "no redistribute static without an entry",
    "no redistribute connected in the router node",
    "no redistribute ospf 1 metric 5",
    "no redistribute table 100 without an entry",
    "no redistribute table-direct 254",
    "no redistribute table-direct 100 in RED",
    "ipv6 redistribute connected",
    "ipv6 redistribute connected given twice",
    "ipv6 redistribute connected, given in IPv4 first",
    "ipv6 redistribute connected in RED",
    "ipv6 redistribute connected route-map RM with a metric in place",
    "ipv6 redistribute connected metric 10 with a route-map in place",
    "ipv6 redistribute connected route-map RM metric 10",
    "ipv6 redistribute connected metric 10 route-map RM",
    "ipv6 no redistribute connected metric 5",
    "ipv6 redistribute table-direct 100",
    "ipv6 redistribute table-direct 100 with a route-map and a metric in place",
    "ipv6 redistribute table-direct 100 metric 10 route-map RM",
    "ipv6 redistribute table-direct 100 metric 20 with a route-map in place",
    "ipv6 redistribute table-direct 255",
    "ipv6 redistribute table-direct 100 in RED",
    "ipv6 redistribute table-direct 254 route-map RM in RED",
    "ipv6 no redistribute table-direct 100 route-map OTHER",
    "ipv6 no redistribute table-direct 254",
    "ipv6 no redistribute table-direct 254 in RED",
]
for case in CASES:
    TestBgpAfCliRedistribute.okfail("redistribute, %s" % case)
