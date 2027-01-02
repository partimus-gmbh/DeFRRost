# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnImmutable(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_immutable"


# The routes of a choice and the number of their orders.
CHOICES = [
    ("a binding with I and a higher number without", 2),
    ("a binding with I and a static route without", 2),
    ("one MAC of two leaves, I with the lower number", 2),
    (
        "one MAC of two leaves, I with the lower number, "
        "another MAC with the highest",
        6,
    ),
    ("two MACs with I, two numbers", 2),
    ("two MACs with I, one number", 2),
    ("two MACs with I, one number and one next hop", 2),
    ("two MACs without I, one number and one next hop", 2),
    ("a stale binding with I and one without", 2),
    (
        "a stale binding with I, its MAC without at another leaf, "
        "another MAC with the highest",
        6,
    ),
]

# The other cases in the order the program prints them.
CASES = [
    "a host here with a higher number, a binding with I comes",
    "a binding with I, a host here comes with a higher number",
    "a host here with a higher number, a route without I comes",
    "a host here with a higher number, I comes under ignore",
    "the host of the binding is here with a higher number",
    "the own gateway's address, a binding with I comes",
    "the binding with I is withdrawn",
    "zebra hears of a binding with I",
    "zebra hears of a MAC that another leaf binds with I",
    "another leaf binds the MAC with I, the choice stays",
    "the leaf that binds the MAC with I goes, the choice stays",
    "a host here comes beside a binding with I, the words",
    "the path of a host stays beside a binding with I",
    "a binding with I takes a host's address and goes at once",
    "a binding with I that takes a host's address and goes, the words",
    "a binding with I takes a host's address and moves at once",
    "a binding with I takes a host's address, then ignore",
    "a binding with I that takes a host's address, then ignore, the words",
    "the session of the leaf that binds the MAC is down",
    "a send to zebra that fails",
    "under ignore zebra hears of no I",
    "a commit of ignore, the choice stays",
    "a commit of honor, the choice stays",
    "a commit of honor changes the choice",
    "a commit of ignore changes the choice",
    "a commit that changes nothing says nothing",
    "a commit of ignore in the wait says nothing yet",
    "a commit of ignore in the wait, the wait ends",
    "a commit of honor in the wait says nothing yet",
    "a commit of honor in the wait, the wait ends",
    "one MAC with I, lines",
    "a second MAC with I, lines",
    "other routes with I in a conflict, lines",
    "the second MAC with I goes, lines",
    "a conflict that is over in the same turn, lines",
    "the conflict again, lines",
    "an update without I ends the conflict, lines",
    "ignore ends the conflict, lines",
    "honor begins it, lines",
    "the routes go, lines",
    "a conflict in a wait and ignore, lines",
    "a conflict in a wait and ignore, the wait ends, lines",
    "a conflict that comes in a wait, lines",
    "a conflict that comes in a wait, the wait ends, lines",
    "a conflict under another Ethernet tag, lines",
    "a conflict under another Ethernet tag, the show",
    "the conflict under the own Ethernet tag as well, lines",
    "the routes under the own Ethernet tag go, lines",
    "the conflict under the other Ethernet tag stays, the show",
    "the routes under the other Ethernet tag go, lines",
    "the own gateway beside two bindings with I, a static one wins",
    "the own gateway beside two bindings with I, the show",
]

for family in ["IPv4", "IPv6"]:
    for name, orders in CHOICES:
        for setting in ["honor", "ignore"]:
            for order in range(1, orders + 1):
                TestBgpEvpnImmutable.okfail(
                    "%s, %s, %s, order %d" % (family, name, setting, order)
                )
    for case in CASES:
        TestBgpEvpnImmutable.okfail("%s, %s" % (family, case))

TestBgpEvpnImmutable.onesimple("end.")
