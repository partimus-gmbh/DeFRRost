# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_af_cli_networks.c adds to the program, in the order the
# program prints them.
class TestBgpAfCliNetworks(frrtest.TestMultiOut):
    program = "./test_bgp_af_cli"


for case in [
    "networks, network, a new one",
    "networks, network, a backdoor of a network in place",
    "networks, no network, another label index",
    "networks, no network",
    "networks, network in RED",
    "networks, aggregate-address, replaced, removed",
    "networks, table-map in IPv4 unicast",
    "networks, table-map in the node of the instance",
    "networks, table-map in IPv6 unicast of RED",
    "networks, distance bgp in IPv4 unicast",
    "networks, distance bgp in IPv6 multicast of RED",
    "networks, distance of a source prefix in IPv4 unicast",
    "networks, distance of a source prefix in IPv6 multicast of RED",
    "networks, bgp dampening in IPv4 unicast",
    "networks, bgp dampening in the node of RED",
]:
    TestBgpAfCliNetworks.okfail(case)
