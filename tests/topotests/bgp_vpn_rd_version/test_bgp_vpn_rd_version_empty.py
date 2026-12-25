#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

r"""
A full announcement of r1's IPv4 VPN RIB is one walk of the whole RIB, of
every RD's table and of none.

    r1 --- s1 --- r2
            \---- r3

r1 originates VPN networks and has the iBGP peers r2 and r3 with the same
outbound policy, so they belong to one update group. r3 starts shut down.

- The RD 65000:1 loses its last network and goes from r1's VPN table, the
  VPN RIB is empty. r3, brought up then, walks the empty RIB into a
  subgroup of its own. That subgroup and r2's have handled the same
  changes and hold no route: they merge into one. r1's advertised routes
  to r3 are an empty set of RDs.
- r3 down again, with maximum-prefix-out 1 in IPv4 VPN; r1 originates one
  network under each of the RDs 65000:1 and 65000:2. r3, brought up then,
  is sent one prefix of the two.
- r1 originates a second network under 65000:1: the summary of r2's IPv4
  VPN RIB counts its three routes, not its two RDs, and r1 shows the three
  routes it advertises to its update group. The statistics of r2's IPv4 VPN
  RIB count its two RDs and three destinations.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from rd_origin import (
    advertised_prefix_limit,
    make_origin_vrfs,
    neighbor_up,
    vpn_network,
)

pytestmark = [pytest.mark.bgpd]

RD = "65000:1"
RD2 = "65000:2"
BACK = "10.1.1.0/24"
OTHER = "10.1.3.0/24"
FOURTH = "10.1.4.0/24"
R1 = "192.168.1.1"
R2 = "192.168.1.2"
R3 = "192.168.1.3"


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for rname in ["r1", "r2", "r3"]:
        tgen.add_router(rname)
        switch.add_link(tgen.gears[rname])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    make_origin_vrfs(tgen.gears["r1"])
    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(check, what, count=60):
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def show_json(router, cmd):
    """The JSON object of a show at router; None where the reply is no JSON
    object (no output, "% bgpd unavailable"): no answer is no empty table."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def vpn_rds(router):
    """{RD: {prefix: paths}} of router's IPv4 VPN table; None where bgpd did
    not answer with the table of its default instance. A table without any
    RD is the reply {} alone, which an absent default instance answers as
    well: {} is an empty table only where `show bgp vrfs json` names the
    default instance."""
    out = show_json(router, "show bgp ipv4 vpn json")
    if out is None:
        return None
    if out == {}:
        vrfs = (show_json(router, "show bgp vrfs json") or {}).get("vrfs")
        return {} if isinstance(vrfs, dict) and "default" in vrfs else None
    routes = out.get("routes")
    rds = routes.get("routeDistinguishers") if isinstance(routes, dict) else None
    return rds if isinstance(rds, dict) else None


def vpn_routes(router):
    "The (RD, prefix) pairs of router's IPv4 VPN table, sorted; None without an answer."
    rds = vpn_rds(router)
    if rds is None:
        return None
    return sorted((rd, prefix) for rd, prefixes in rds.items() for prefix in prefixes)


def check_routes(router, want):
    "A check: router's VPN table holds exactly the (RD, prefix) pairs of want."
    got = vpn_routes(router)
    if got == sorted(want):
        return None
    return "{} holds {}, not {}".format(router.name, got, sorted(want))


def check_no_rd(router, rd):
    "A check: router answers with its VPN table and the table does not name rd."
    rds = vpn_rds(router)
    if rds is None:
        return "{} did not answer with its VPN table".format(router.name)
    return "{} names {}: {}".format(router.name, rd, rds[rd]) if rd in rds else None


def peer_state(router, peer):
    "The BGP state of peer at router; None where bgpd did not answer."
    out = show_json(router, "show bgp neighbors {} json".format(peer))
    if out is None or not isinstance(out.get(peer), dict):
        return None
    return out[peer].get("bgpState")


def check_state(router, peer, established):
    "A check: router's session to peer is Established, or is not (and bgpd answers)."
    state = peer_state(router, peer)
    if state is not None and (state == "Established") == established:
        return None
    return "{} to {}: {}".format(router.name, peer, state)


def subgroups(r1):
    """The subgroups of r1's IPv4 VPN update groups: the peers of each; None
    where bgpd did not answer."""
    out = show_json(r1, "show bgp ipv4 vpn update-groups json")
    if out is None:
        return None
    return [
        sorted(subgrp.get("peers", []))
        for updgrp in out.get("default", {}).values()
        for subgrp in updgrp.get("subGroup", [])
    ]


def check_one_subgroup(r1):
    "A check: r2 and r3 are the peers of one subgroup, and it is the only one."
    got = subgroups(r1)
    if got == [[R2, R3]]:
        return None
    return "r1's VPN subgroups: {}".format(got)


def advertised(r1, peer):
    """The (RD, prefix) pairs r1 holds as sent to peer in IPv4 VPN, sorted;
    None where bgpd did not answer with them, [] where it sent none."""
    out = show_json(
        r1, "show bgp ipv4 vpn neighbors {} advertised-routes json".format(peer)
    )
    if out is None or not isinstance(out.get("advertisedRoutes"), dict):
        return None
    # each RD's object names its RD ("rd": "65000:1") beside its prefixes
    pairs = sorted(
        (rd, prefix)
        for rd, prefixes in out["advertisedRoutes"].items()
        if isinstance(prefixes, dict)
        for prefix, entry in prefixes.items()
        if isinstance(entry, dict)
    )
    if out.get("totalPrefixCounter") != len(pairs):
        return None
    return pairs


def check_advertised(r1, peer, want):
    "A check: r1 answers that it sent peer exactly the (RD, prefix) pairs of want."
    got = advertised(r1, peer)
    return None if got == sorted(want) else "r1 sent {} {}".format(peer, got)


def test_converge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    expect(functools.partial(check_state, r2, R1, True), "no session")
    expect(functools.partial(check_routes, r2, [(RD, BACK)]), "r2 lacks the route")


def test_fresh_subgroup_without_rd():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]

    vpn_network(r1, BACK, RD, False)
    expect(functools.partial(check_routes, r2, []), "r2 keeps the route")
    expect(functools.partial(check_no_rd, r1, RD), "the RD stays at r1")
    expect(functools.partial(check_routes, r1, []), "r1's VPN table is not empty")

    neighbor_up(r1, R3, True)
    expect(functools.partial(check_state, r3, R1, True), "no session r3")
    expect(functools.partial(check_routes, r3, []), "r3 holds a route")
    expect(functools.partial(check_one_subgroup, r1), "r2 and r3 apart")
    expect(functools.partial(check_advertised, r1, R3, []), "r1's routes to r3")


def test_max_prefix_out_across_rds():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    both = [(RD, BACK), (RD2, OTHER)]

    neighbor_up(r1, R3, False)
    expect(functools.partial(check_state, r1, R3, False), "r3 stays up")
    advertised_prefix_limit(r1, R3, 1)
    vpn_network(r1, BACK, RD, True)
    vpn_network(r1, OTHER, RD2, True)
    expect(functools.partial(check_routes, r2, both), "r2 lacks a route")

    neighbor_up(r1, R3, True)
    expect(functools.partial(check_state, r3, R1, True), "no session r3")

    def sent_something():
        pairs = advertised(r1, R3)
        return None if pairs else "r1 sent r3 {}".format(pairs)

    expect(sent_something, "r1 sent r3 nothing")
    # the full announcement to r3 is one walk of the RIB in one event: the
    # adj-out holds all it made once it holds any
    sent = advertised(r1, R3)
    assert sent and len(sent) == 1, "r1 sent r3 {}, the limit is 1".format(sent)
    expect(functools.partial(check_routes, r3, sent), "r3 holds other routes")


def test_summary_counts_routes_of_every_rd():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    three = [(RD, BACK), (RD, FOURTH), (RD2, OTHER)]

    vpn_network(r1, FOURTH, RD, True)
    expect(functools.partial(check_routes, r2, three), "r2 lacks a route")

    def rib_count():
        out = show_json(r2, "show bgp ipv4 vpn summary json")
        got = (out or {}).get("ribCount")
        # the routes of r2's VPN RIB, two under one RD and one under another
        return (
            None if got == len(three) else "ribCount {}, not {}".format(got, len(three))
        )

    expect(rib_count, "r2's summary does not count the routes of its VPN RIB")


def test_update_groups_show_vpn_routes():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def shown():
        out = r1.vtysh_cmd("show bgp ipv4 vpn update-groups advertised-routes")
        missing = [p for p in (BACK, FOURTH, OTHER) if p not in out]
        return "r1 does not show {}:\n{}".format(missing, out) if missing else None

    # the routes r1 advertises to its update group, under both RDs
    expect(shown, "r1's update groups show no VPN route", count=30)


def stats_of(out):
    "The statistics object of a statistics show: the dict that counts destinations."
    if isinstance(out, dict):
        if "destinationCount" in out or "totalPrefixes" in out:
            return out
        items = out.values()
    elif isinstance(out, list):
        items = out
    else:
        return None
    for item in items:
        found = stats_of(item)
        if found is not None:
            return found
    return None


def test_statistics_count_rds_and_destinations():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    want = {"rdTableCount": 2, "destinationCount": 3}

    def counted():
        try:
            out = json.loads(r2.vtysh_cmd("show bgp ipv4 vpn statistics json"))
        except ValueError:
            return "r2 answered no JSON"
        stats = stats_of(out) or {}
        got = {key: stats.get(key) for key in want}
        # two RDs, one with two networks of r1 and one with one
        return None if got == want else "counts {}, not {}".format(got, want)

    expect(
        counted, "r2's statistics do not count the RDs and destinations of its VPN RIB"
    )


def test_memory_leaks():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
