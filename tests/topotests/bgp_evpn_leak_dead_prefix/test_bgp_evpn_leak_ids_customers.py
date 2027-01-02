#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two tenants with an AS and a domain id of D-PATH each import from each other, and both
have the same prefix and a default route from a router of a customer. Some announce
every path with the address of its router (gateway-ip). The routers are at one leaf or at two,
and a third leaf has the tenants and no such router (customers.py).

Every flow of a host in either tenant at each leaf has an answer, and none goes
round. Then the link of the customer router of s goes down and comes back: the
hosts of s move to the one of t and back.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import customers, fabric

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PAIRS = tuple(fabric.CUSTOMER_PAIRS) + tuple(fabric.GATEWAY_PAIRS)
FABRIC = customers.Customers(PAIRS, ids="all")
# the leaf of the host, across the fabric, the tenant at the other end, a leaked route
MOST_HOPS = 4
# from one tenant of a leaf into the other one, for a flow: there, and its answer
MOST_BETWEEN = 3
# seconds without an answer while the hosts move from one customer router to the other
MOVED_BY = 2
EVERY = 0.02
OWN_ROUTER = ("one-leaf-third-imported",)


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)


def teardown_module(_mod):
    FABRIC.stop()
    get_topogen().stop_topology()


def all_flows(tgen, pair):
    return {
        (leaf, side, family, to): FABRIC.flows(tgen, pair, leaf, side, family, to)
        for leaf, side in FABRIC.hosts(pair)
        for family in fabric.FAMILIES
        for to in customers.TO
    }


def named(found):
    "found with keys that a file can hold."
    return {" ".join(key): value for key, value in found.items()}


@pytest.fixture(name="seen", scope="module")
def fixture_seen():
    "The paths and the flows of every pair with both customer routers."
    tgen = get_topogen()
    FABRIC.settled(tgen)
    return {
        "paths": FABRIC.paths(tgen),
        "flows": {pair: all_flows(tgen, pair) for pair in PAIRS},
    }


@pytest.fixture(name="moved", scope="module")
def fixture_moved(seen):
    """One pair after the other: streams of all hosts, while the customer router of
    s goes and comes back, and the flows and paths while it is away."""
    assert seen
    tgen = get_topogen()
    out = {}
    for pair in PAIRS:
        streams = FABRIC.streams(tgen, pair)
        FABRIC.settled(tgen)
        entry = {"down": time.monotonic()}
        FABRIC.link_of(tgen, pair, "s", "down")
        FABRIC.settled(tgen, [(pair, "s")])
        entry["flows"] = all_flows(tgen, pair)
        entry["up"] = time.monotonic()
        FABRIC.link_of(tgen, pair, "s", "up")
        FABRIC.settled(tgen)
        entry["runs"] = FABRIC.ended(streams)
        entry["flows back"] = all_flows(tgen, pair)
        out[pair] = entry
    return out


@pytest.mark.parametrize("to", customers.TO)
@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
def test_every_flow_has_an_answer(seen, record_property, pair, family, to):
    record_property("paths", json.dumps(named(seen["paths"][(pair, family, to)])))
    flows = {
        key[:2]: found
        for key, found in seen["flows"][pair].items()
        if key[2:] == (family, to)
    }
    record_property("flows", json.dumps(named(flows)))
    lost = {key: found["lost"] for key, found in flows.items() if found["lost"]}
    assert not lost


@pytest.mark.parametrize("pair", PAIRS)
def test_no_flow_goes_round(seen, pair):
    far = {
        key: found
        for key, found in seen["flows"][pair].items()
        if found["expired"]
        or found["dropped"]
        or found["between"] > MOST_BETWEEN * found["sent"]
        or any(
            int(hops) > MOST_HOPS for way in ("there", "back") for hops in found[way]
        )
    }
    assert not far


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
def test_tenants_do_not_lead_to_each_other(seen, pair, family):
    "What the kernels have, whichever way the flows of the hosts took."
    found = {
        to: customers.leads_to_the_other(seen["paths"][(pair, family, to)], pair)
        for to in customers.TO
    }
    assert found == {to: [] for to in customers.TO}


def longest_outage(runs, begin, end):
    "How long a stream had no answer at a stretch between begin and end."
    return max(
        (
            last - first + EVERY
            for who, first, last, _ in runs
            if who is None and last >= begin and first < end
        ),
        default=0,
    )


@pytest.mark.parametrize("pair", PAIRS)
def test_hosts_move_to_the_other_customer_router(moved, record_property, pair):
    entry = moved[pair]
    for key in ("flows", "flows back", "runs"):
        record_property(key, json.dumps(named(entry[key])))
    record_property("down", entry["down"])
    record_property("up", entry["up"])
    wrong = {
        key: found
        for key, found in entry["flows"].items()
        if found["lost"] or list(found["by"]) != ["t"]
    }
    assert not wrong
    late = {
        key: longest_outage(runs, entry["down"], entry["up"])
        for key, runs in entry["runs"].items()
    }
    assert max(late.values()) < MOVED_BY, late


@pytest.mark.parametrize("pair", PAIRS)
def test_nothing_is_lost_when_the_customer_router_is_back(moved, pair):
    entry = moved[pair]
    lost = {k: found["lost"] for k, found in entry["flows back"].items()}
    assert not any(lost.values()), lost
    late = {
        key: longest_outage(runs, entry["up"], float("inf"))
        for key, runs in entry["runs"].items()
    }
    assert max(late.values()) < MOVED_BY, late


@pytest.mark.parametrize("pair", OWN_ROUTER)
def test_hosts_leave_by_the_router_of_their_tenant(seen, moved, pair):
    """With use-imported-attributes the way over the other tenant is the longer one.
    Both customer routers are at one leaf, before one goes and when it is back."""
    for flows in (seen["flows"][pair], moved[pair]["flows back"]):
        wrong = {key: f["by"] for key, f in flows.items() if list(f["by"]) != [key[1]]}
        assert not wrong
