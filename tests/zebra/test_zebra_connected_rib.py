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

CARRIER = [
    "the kernel's is not gone by without a carrier",
    "the kernel's is gone by with a carrier",
    "the kernel's stays without being gone by when the carrier is lost",
    "the kernel's is gone by again when the carrier is back",
]

LINK_LOCAL = ["a link-local address asks for none"]

MADE_ROUTES = [
    "a subnet's route that somebody made asks for a walk",
    "a route through a gateway asks for none",
]

FROM_A_PREFIX = [
    "a route from a prefix is one beside the other",
    "it goes with the kernel's",
    "the other stays",
    "the other goes with the kernel's",
    "the one from a prefix stays",
]

OTHER_NEXTHOPS = [
    "a route with two nexthops is a kernel route",
    "a route with two nexthops goes with the kernel's",
    "a route through a gateway is a kernel route",
    "a route through a gateway goes with the kernel's",
    "the connected route stays when one through a gateway goes",
    "one with two nexthops takes the place of the connected route",
    "the connected route takes its place again",
    "nothing is left of what was replaced",
]

WAITING = [
    "a route that waits goes with its device",
    "it goes also when the device is up again by its turn",
    "one told after that stays",
    "one that waits over another device stays",
    "what the one that waits replaced does not come back",
]
WAITING_WITHOUT_ADDRESS = {
    "IPv4": "a route that waits goes with the last address",
    "IPv6": "a route that waits stays without an address",
}

# the kernel's routes, and the losses each stays through: IPv4, IPv6
LOSSES = [
    "eth0 goes down",
    "eth0 loses the carrier",
    "eth0 loses the last IPv4 address",
    "eth1 goes down",
    "eth1 loses the last IPv4 address",
]
EVERY = [True] * 5
OF_ITS_OWN = ([False, True, False, True, True], [False, True, True, True, True])
OF_AN_OBJECT = ([False, False, True, True, True],) * 2
ROUTES = [
    ("on link, with its address", OF_ITS_OWN),
    ("on link, with another address", OF_ITS_OWN),
    ("on link, without an address", OF_ITS_OWN),
    ("through a gateway", OF_ITS_OWN),
    ("over two interfaces", (EVERY, EVERY)),
    ("by an object, with an address", OF_AN_OBJECT),
    ("by an object, without an address", OF_AN_OBJECT),
    ("to nowhere", (EVERY, EVERY)),
    ("to nowhere by an object", (EVERY, EVERY)),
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
    for case in CARRIER + ["an address with a subnet asks for a walk"]:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))
    for case in LINK_LOCAL if family == "IPv6" else []:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))
    for case in MADE_ROUTES:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))
    for case in FROM_A_PREFIX if family == "IPv6" else []:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))
    TestZebraConnectedRib.okfail(
        "%s: every order: a connected route for each the kernel has, or the address's"
        % family
    )
    for case in OTHER_NEXTHOPS:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))
    for state in ["up", "down", "tentative", "a duplicate"]:
        for case in [
            "eth1 has an address that is %s: eth0 is connected",
            "eth1 has an address that is %s: eth0 has a route",
            "the address of eth1 that was %s goes: eth0 has its route",
        ] + (
            ["eth1 gets an address that is %s: a route out of it makes way"]
            if state != "down"
            else []
        ):
            TestZebraConnectedRib.okfail("%s: %s" % (family, case % state))
    for case in WAITING + [WAITING_WITHOUT_ADDRESS[family]]:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))
    for route, stays in ROUTES:
        for loss, kept in zip(LOSSES, stays[family == "IPv6"]):
            if "without an address" in route and loss == LOSSES[2]:
                continue
            for waits in ["", ", that waits"]:
                TestZebraConnectedRib.okfail(
                    "%s: a route %s%s, %s: it %s"
                    % (family, route, waits, loss, "stays" if kept else "goes")
                )
    for start in (
        ["both have an address", "eth0 has none", "none has one"]
        if family == "IPv4"
        else []
    ):
        TestZebraConnectedRib.okfail(
            "%s: a route over two interfaces, given while %s, through all that happens"
            % (family, start)
        )
    for case in [
        "what a walk over all routes finds is found from the device",
        "each route is on the list of its group",
    ]:
        TestZebraConnectedRib.okfail("%s: %s" % (family, case))

TestZebraConnectedRib.exit_cleanly()
