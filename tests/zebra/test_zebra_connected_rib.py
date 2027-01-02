# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraConnectedRib(frrtest.TestMultiOut):
    program = "./test_zebra_connected_rib"


ORDERS = [
    "100, then 200, 100 goes",
    "100, then 200, 200 goes",
    "200, then 100, 100 goes",
    "200, then 100, 200 goes",
]
STAYS = [200, 100, 200, 100]

CASES = [
    "a route the kernel names twice is one",
    "it stays when another goes that zebra does not have",
    "it goes with the kernel's",
    "an address that asks has the connected route",
    "it is the only one beside two of the kernel",
    "it stays when those go",
    "it goes with the address",
    "an address that asks takes the place of two of the kernel",
    "its route is there when both are gone",
    "none is left without addresses",
]

DROPPED = [
    "the kernel's stay when another device goes down",
    "the kernel's go with their device",
]
WITHOUT_ADDRESS = {
    "IPv4": "the kernel's goes with the last address",
    "IPv6": "the kernel's stays without one",
}

FROM_A_PREFIX = [
    "a route from a prefix is one beside the other",
    "it goes with the kernel's",
    "the other stays",
    "the other goes with the kernel's",
    "the one from a prefix stays",
]

for family in ["IPv4", "IPv6"]:
    for order, stays in zip(ORDERS, STAYS):
        for case in [
            "both are connected routes, the first is 100",
            "the subnet stays connected by %u" % stays,
            "it is not connected after the last",
        ]:
            TestZebraConnectedRib.okfail("%s: %s: %s" % (family, order, case))
    for case in CASES + DROPPED:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))
    for case in [
        WITHOUT_ADDRESS[family],
        "the route of an address goes with the address alone",
    ]:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))
    for case in FROM_A_PREFIX if family == "IPv6" else []:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))
    TestZebraConnectedRib.okfail(
        "%s: every order: a connected route for each the kernel has, or the address's"
        % family
    )

TestZebraConnectedRib.exit_cleanly()
