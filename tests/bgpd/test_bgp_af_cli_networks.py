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
]:
    TestBgpAfCliNetworks.okfail(case)
