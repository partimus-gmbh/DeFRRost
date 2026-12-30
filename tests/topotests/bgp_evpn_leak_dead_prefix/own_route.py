# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A tenant that has a prefix by a route of its own and by a copy leaked from another
tenant of the leaf: its own route carries the traffic alone while it is the best one.

Every leaf that leaks has both tenants of a pair, and all tenants have the AS of
their leaf. So of a prefix at one leaf each other leaf has two direct EVPN routes,
one in each tenant, and a copy of each in the other tenant, all of them equal.

Of equal eBGP routes the one that came first stays the best one. Without
compare-router-id that can be the copy, and the own route shares the load with it.
In the other tenant of the leaf the own route has to be the best one then, else
each would send packets to the other.

Between iBGP leaves the tenants do not announce again what they have from EVPN
(readvertise-evpn-routes disable). Else a leaf whose best path is a copy announces
it again, and that route wins by a lower router ID at the next leaf: leaf1 and leaf2
can keep each other's copies the best ones, or announce and withdraw them in turn,
without end. The LAN of leaf3, that is in s alone, is enough for that. It hangs on the
order in which the routes come. With eBGP the path of a route that is announced again
is longer, and the pairs without the setting are asked there.
"""

from bgp_evpn_leak_dead_prefix.cases import mixed, ways_back
from bgp_evpn_leak_dead_prefix.fabric import (
    FAMILIES,
    LEAVES,
    all_there,
    kernel_ways,
    quiet,
    reaches,
    setting,
    sides,
    tables,
    tenants_on_the_way,
)

INTERNAL_PAIRS = ("everywhere-disable", "at-leaf1-disable", "at-leaf2-disable")
EXTERNAL_PAIRS = (
    "everywhere-disable",
    "at-leaf1",
    "at-leaf2",
    "everywhere",
    "everywhere-router-id",
)
# the routes come for the first time, all at once again on one leaf, and from their origin
STEPS = ("come", "reset", "again")


def leaking(pair):
    return [leaf for leaf in LEAVES if sides(pair, leaf) == "st"]


def seen_in_every_step(tgen, fabric):
    "The ways of the kernels and which hosts have an answer, in each step."
    seen = {}
    for step in STEPS:
        if step == "reset":
            tgen.gears["leaf1"].vtysh_cmd("clear bgp *")
        elif step == "again":
            fabric.withdraw(tgen)
            assert quiet(tgen, fabric), "updates go on"
            fabric.give_back(tgen)
        lacking = all_there(tgen, fabric)
        assert not lacking, "the prefix never came: %s" % lacking
        seen[step] = {
            "back": ways_back(tgen, fabric),
            "there": kernel_ways(tgen, fabric),
            "tables": tables(tgen, fabric),
            "reaches": {
                (pair, family, leaf): reaches(tgen, pair, family, leaf)
                for pair in fabric.pairs
                for family in FAMILIES
                for leaf in leaking(pair)
            },
        }
    return seen


def places(pair):
    "Both tenants of each leaf that has the prefix from another one."
    return [
        (leaf, side)
        for leaf in leaking(pair)
        for side in sides(pair, leaf)
        if leaf != setting(pair, "origin")
    ]


def copy_is_best(seen, pair, family, place):
    best = [path for path in seen["tables"][(pair, family)][place] if path["best"]]
    assert len(best) == 1, "%s: %s" % (place, best)
    return best[0]["vrf"] is not None


def first_can_stay(fabric, pair):
    "The route that came first stays the best one, the own one or the copy."
    return fabric.external and not setting(pair, "best_path")


def own_route_is_best(fabric, seen, pair, family):
    """In every place, or where the route that came first stays the best one in one
    tenant of each leaf at least."""
    copies = [p for p in places(pair) if copy_is_best(seen, pair, family, p)]
    if first_can_stay(fabric, pair):
        leaves = [leaf for leaf, _ in copies]
        assert len(leaves) == len(set(leaves)), "a copy is best in both: %s" % copies
    else:
        assert not copies, "a copy is best: %s" % copies


def own_route_is_used_alone(seen, pair, family):
    "Wherever it is the best one. Beside a copy that is the best one it is used too."
    wanted = {
        (leaf, side): (
            {"s", "t"} if copy_is_best(seen, pair, family, (leaf, side)) else {side}
        )
        for leaf, side in places(pair)
    }
    found = {
        (leaf, side): tenants_on_the_way(
            pair, seen["there"]["%s %s %s %s" % (pair, family, leaf, side)]
        )
        for leaf, side in places(pair)
    }
    assert found == wanted, "%s instead of %s" % (found, wanted)


def answers_have_one_way(fabric, seen, pair, family):
    """The ways to the LANs of the leaves whose hosts send: one tenant alone at a
    leaf can share its load with a copy, where that can have come first."""
    allowed = 1 if first_can_stay(fabric, pair) else 0
    for of in leaking(pair):
        found = mixed(seen["back"][of], pair, family)
        for leaf in leaking(pair):
            here = [place for place in found if place.split()[2] == leaf]
            assert len(here) <= allowed, "to the LAN of %s: %s" % (of, found)


def hosts_reach_it(seen, pair, family):
    found = {leaf: seen["reaches"][(pair, family, leaf)] for leaf in leaking(pair)}
    assert found == {leaf: True for leaf in leaking(pair)}, found
