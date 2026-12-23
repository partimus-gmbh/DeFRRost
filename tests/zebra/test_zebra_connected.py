# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraConnected(frrtest.TestMultiOut):
    program = "./test_zebra_connected"


# the cases of test_zebra_connected.c, in the order it runs them
CASES = [
    "two IPv4 addresses of a subnet",
    "three IPv4 addresses of a subnet",
    "IPv4 addresses with metrics",
    "IPv4, one asks for no route",
    "IPv4, none asks for a route",
    "an IPv4 address with two prefix lengths",
    "an IPv4 address with two peers",
    "two IPv6 addresses of a subnet",
    "three IPv6 addresses of a subnet",
    "IPv6 addresses with metrics",
    "IPv6, one asks for no route",
    "the IPv6 subnet of zeros",
    "IPv6, a temporary address beside two others, one asks for no route",
    "IPv4: the addresses of its own interface decide on a route of the kernel",
    "IPv6: the addresses of its own interface decide on a route of the kernel",
    "the kernel's routes are looked for once when an address comes",
    "a connected route that is not told",
    "a connected route that stays",
    "a local route that is not told",
    "a local route that stays",
    "another metric",
    "a route for unicast only",
    "a route told twice",
    "a kernel route that stays",
]

for case in CASES:
    TestZebraConnected.okfail(case)
