# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"The steps and the checks that the modules of bgp_evpn_leak_dead_prefix share."

import time

from bgp_evpn_leak_dead_prefix.fabric import (
    FAMILIES,
    LEAVES,
    all_there,
    gone_at,
    kernel_ways,
    lan_prefix,
    named,
    quiet,
    reaches,
    record,
    setting,
    sides,
    tables,
    tenants_on_the_way,
    trips,
    watch,
)

# how long the tables are looked at, and by when a withdrawn prefix is gone
WATCHED_FOR = 180
GONE_BY = 60
# whose hosts send to the prefix while it is there
SENDERS = ("leaf1", "leaf2", "leaf4")


def ways_back(tgen, fabric):
    "The ways to the LAN of each leaf, for the answers to its host."
    all_there(tgen, fabric)
    assert quiet(tgen, fabric), "updates go on"
    return {
        leaf: kernel_ways(
            tgen, fabric, lambda pair, family, of=leaf: lan_prefix(pair, of, family)
        )
        for leaf in LEAVES
    }


def mixed(ways, pair, family):
    return {
        place: hops
        for place, hops in ways.items()
        if place.startswith("%s %s " % (pair, family))
        and len(tenants_on_the_way(pair, hops)) > 1
    }


def no_load_is_shared_with_a_leaked_copy(back, seen, pair, family):
    found = {"prefix": mixed(seen["there"]["kernel"], pair, family)}
    found.update({leaf: mixed(ways, pair, family) for leaf, ways in back.items()})
    found = {to: places for to, places in found.items() if places}
    assert not found


def withdraw_and_watch(tgen, fabric):
    """All pairs have their prefix and lose it. What is seen from then on, and
    where the traffic to it goes in the end."""
    seen = {"lacking": all_there(tgen, fabric), "quiet": quiet(tgen, fabric)}
    seen["places"] = {pair: fabric.places(pair) for pair in fabric.pairs}
    seen["reaches"] = {
        (p, f, leaf): reaches(tgen, p, f, leaf)
        for p in fabric.pairs
        for f in FAMILIES
        for leaf in SENDERS
        if sides(p, leaf)
    }
    before = {(p, f): trips(tgen, p, f) for p in fabric.pairs for f in FAMILIES}
    seen["there"] = {
        "tables": named(tables(tgen, fabric)),
        "kernel": kernel_ways(tgen, fabric),
    }
    fabric.withdraw(tgen)
    return ending(tgen, fabric, "withdrawn", seen, before)


def ending(tgen, fabric, name, seen, before):
    "Watch the tables from now on, and then the traffic."
    looks = watch(tgen, fabric, WATCHED_FOR, time.monotonic())
    seen["looks"] = looks
    seen["trips"] = {(p, f): trips(tgen, p, f) for p in fabric.pairs for f in FAMILIES}
    more = {
        "lacking": seen["lacking"],
        "there": seen.get("there", {}),
        "quiet": seen["quiet"],
        "reaches": {
            "%s %s %s" % key: got for key, got in seen.get("reaches", {}).items()
        },
        "gone": {"%s %s" % key: gone_at(looks, *key) for key in seen["trips"]},
        "trips": {
            "%s %s" % key: [before.get(key), after]
            for key, after in seen["trips"].items()
        },
    }
    record(tgen, name, looks, more)
    return seen


def prefix_goes(seen, pair, family):
    lacking = seen["lacking"].get("%s %s" % (pair, family))
    assert not lacking, "the prefix never came to %s" % lacking
    gone = gone_at(seen["looks"], pair, family)
    left = seen["looks"][-1]["tables"][(pair, family)]
    assert gone is not None, "%d s after the withdrawal %s still have it: %s" % (
        WATCHED_FOR,
        sorted(left),
        left,
    )
    assert gone <= GONE_BY, "gone after %s s" % gone


def hosts_reach_it(seen, pair, family):
    """While the prefix is there the host behind each leaf reaches it, but for one
    whose tenant has not the prefix."""
    source = setting(pair, "source")
    for leaf in SENDERS:
        if source == "connected" and sides(pair, leaf):
            wanted = (leaf, sides(pair, leaf)[0]) in seen["places"][pair]
            assert seen["reaches"][(pair, family, leaf)] == wanted, leaf


def traffic_does_not_go_round(seen, pair, family):
    "A packet to a prefix that nobody has crosses the fabric once at most."
    assert seen["trips"][(pair, family)] <= 1


def updates_end(seen):
    "No node sends an UPDATE message any more."
    late = [look["updates"] for look in seen["looks"] if look["at"] >= GONE_BY]
    assert late[0] == late[-1], "still sent after %d s: %s, then %s" % (
        GONE_BY,
        late[0],
        late[-1],
    )
