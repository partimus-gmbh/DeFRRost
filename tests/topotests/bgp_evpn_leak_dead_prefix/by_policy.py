# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A fabric whose leaves allow every AS of theirs in each EVPN route without a limit, by
a policy beside allow-own-as 0. That is about the AS of the leaf. An import into a
tenant with another AS refuses that one: no tenant takes a route with its own AS from
the other one, a prefix that comes and goes many times is gone behind the last time,
and no node sends UPDATE messages any more.
"""

import time

from bgp_evpn_leak_dead_prefix import cases, fabric

PAIRS = ("everywhere-own-ases", "own-ases", "crossed-own-ases")
TIMES = 20
ANY = {
    "name": "ANY",
    "default-action": {"type": "accept", "allow-own-as": {"occurrences": "unlimited"}},
}


class ByPolicy(fabric.Fabric):
    def default_bgp(self, node):
        out = super().default_bgp(node)
        if node != fabric.MIDDLE:
            for neighbor in out["neighbor"]:
                evpn = neighbor["address-family"]["l2vpn-evpn"]
                evpn["allow-own-as"] = 0
                evpn["allow-own-as-policy"] = ["ANY"]
        return out

    def policies(self, node):
        return [] if node == fabric.MIDDLE else [ANY]


def seen_behind_the_last_time(tgen, fab):
    "Every pair has its prefix and loses it, again and again. Then the tables."
    seen = {"lacking": fabric.all_there(tgen, fab), "quiet": fabric.quiet(tgen, fab)}
    for number in range(TIMES):
        fab.withdraw(tgen)
        # not always at the same point of what the one before has set off
        time.sleep(0.1 * (number % 7))
        fab.give_back(tgen)
        time.sleep(0.1 * (number % 5))
    seen["again"] = fabric.all_there(tgen, fab)
    seen["there"] = fabric.tables(tgen, fab)
    fab.withdraw(tgen)
    seen["looks"] = fabric.watch(tgen, fab, cases.GONE_BY + 30, time.monotonic())
    fabric.record(tgen, "withdrawn", seen["looks"], {"again": seen["again"]})
    return seen


def comes_back(seen, pair, family):
    lacking = seen["again"].get("%s %s" % (pair, family))
    assert not lacking, "the prefix never came back to %s" % lacking


def no_own_as_from_the_other_tenant(seen):
    "A route with the VRF of its next hop is from the other tenant."
    taken = []
    for tables in [seen["there"]] + [look["tables"] for look in seen["looks"]]:
        for (pair, family), places in tables.items():
            for (leaf, side), paths in places.items():
                own = str(fabric.OWN_ASES[side])
                taken += [
                    "%s %s: %s %s has %s" % (pair, family, leaf, side, path["path"])
                    for path in paths
                    if path["vrf"] and own in path["path"].split()
                ]
    assert not taken, "%d, the first ones: %s" % (len(taken), taken[:5])
