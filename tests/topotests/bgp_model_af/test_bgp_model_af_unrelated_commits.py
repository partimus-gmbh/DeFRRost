#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The family lists of an instance in a model bgpd stay untouched while
another instance changes. Each commit applies the whole tree to every
instance; an entry the tree still has is neither removed nor made again.

r1's base instance has the network 10.30.1.0/24, the aggregate
10.30.0.0/16 over it, the distance-by-source entry of r2's address
(distance 150) and the VPN network 10.60.1.0/24 under rd-as2 65000:7.
The view v1 (AS 65010) is the other instance: three commits each add a
network to its IPv4 unicast.

What must stay, each read where it shows:
- in r1's bgpd: the version of the destination of the network, of the
  aggregate and of the VPN network (bgp_bump_version(): it moves at every
  change of the selected path, so also where a path is made again);
- at r2: no UPDATE from r1 but the one of the closing marker, a network
  of the base instance outside the aggregate that r2 must get. The
  session is in order: what r1 sent before the marker is at r2 when the
  marker is;
- in r1's zebra: the routes bgpd added or replaced in IPv4 (show zebra
  client json, the counters of the bgp client), read once they settle.
  An entry of distance-by-source made again announces the family to
  zebra again; an aggregate made again replaces its route.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_lib import commit_top
from lists_lib import R2, R2_PREFIX, start, up
from scalars_lib import (
    commit,
    distance_is,
    family,
    lines_are,
    wait_for,
    zebra_route,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2")
V4 = "address-family ipv4 unicast"
VPN = "address-family ipv4 vpn"
VIEW = "router bgp 65010 view v1"
NETWORK = "10.30.1.0/24"
AGGREGATE = "10.30.0.0/16"
SOURCE = "%s/32" % R2
VPN_RD = "65000:7"
VPN_NETWORK = "10.60.1.0/24"
# the markers: networks of the base instance outside the aggregate
OPENING = "10.31.0.0/24"
CLOSING = "10.32.0.0/24"
# the networks the commits of the view add, one each
VIEW_NETWORKS = ["10.77.%d.0/24" % i for i in range(1, 4)]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def vtysh_json(router, cmd):
    """The JSON answer of router to cmd; None where it gives none (a daemon
    that does not answer is no empty table)."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def base_lists():
    "The base instance's network, aggregate, distance-by-source and VPN network."
    return {
        "address-family": {
            "ipv4-unicast": {
                "network": [{"prefix": NETWORK}],
                "aggregate": [{"prefix": AGGREGATE}],
                "distance-by-source": [{"prefix": SOURCE, "distance": 150}],
            },
            "ipv4-vpn": {
                "network": {
                    "rd-as2": [
                        {
                            "administrator": 65000,
                            "assigned-number": 7,
                            "prefix": VPN_NETWORK,
                            "label": 100,
                        }
                    ]
                }
            },
        }
    }


def view(networks):
    "The view v1 with AS 65010 and the networks in its IPv4 unicast."
    return {
        "view": [
            {
                "name": "v1",
                "autonomous-system": 65010,
                "address-family": {
                    "ipv4-unicast": {"network": [{"prefix": p} for p in networks]}
                },
            }
        ]
    }


def versions(r1):
    """The version of each of the destinations of the base instance's
    lists in r1's bgpd; None for one where bgpd did not answer or holds no
    such destination."""
    got = {}
    for prefix in (NETWORK, AGGREGATE):
        out = vtysh_json(r1, "show bgp ipv4 unicast %s json" % prefix)
        got[prefix] = (out or {}).get("version") if (out or {}).get("paths") else None
    out = vtysh_json(r1, "show bgp ipv4 vpn rd %s %s json" % (VPN_RD, VPN_NETWORK))
    entry = (out or {}).get(VPN_RD)
    if isinstance(entry, dict) and entry.get("paths"):
        got[VPN_NETWORK] = entry.get("version")
    else:
        got[VPN_NETWORK] = None
    return got


def updates_from_r1(r2):
    "How many UPDATEs r2 got from r1; None where r2 did not answer."
    out = vtysh_json(r2, "show bgp neighbors 192.0.2.1 json")
    if out is None:
        return None
    return out.get("192.0.2.1", {}).get("messageStats", {}).get("updatesRecv")


def zebra_bgp_routes(r1):
    """The IPv4 routes r1's zebra got from bgpd, added and replaced, over
    all of bgpd's zebra sessions; None where zebra did not answer or knows
    no client bgp."""
    out = vtysh_json(r1, "show zebra client json")
    if out is None or not out.get("bgp"):
        return None
    total = 0
    for client in out["bgp"]:
        routes = client.get("ipv4Routes", {})
        total += routes.get("add", 0) + routes.get("update", 0)
    return total


def settled_zebra(r1):
    "zebra_bgp_routes() once three reads in a row, a second apart, agree."
    reads = []

    def check():
        reads.append(zebra_bgp_routes(r1))
        last = reads[-3:]
        if len(last) == 3 and last[0] is not None and last[0] == last[1] == last[2]:
            return None
        return "zebra's counts of bgp move or are missing: %s" % last

    wait_for(check, "zebra's counts of bgp do not settle")
    return reads[-1]


def r2_has(r2, prefixes):
    "A check: r2 has a path from r1 for each of prefixes."

    def check():
        missing = []
        for prefix in prefixes:
            out = vtysh_json(r2, "show bgp ipv4 unicast %s json" % prefix)
            if out is None:
                return "r2 did not answer"
            if not any(
                path.get("peer", {}).get("peerId") == "192.0.2.1"
                for path in out.get("paths", [])
            ):
                missing.append(prefix)
        return None if not missing else "r2 lacks %s from r1" % missing

    return check


def in_zebra(r1, prefix):
    "A check: r1's zebra has a selected BGP route of prefix."

    def check():
        return None if zebra_route(r1, prefix) else "%s not in r1's zebra" % prefix

    return check


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    wait_for(distance_is(tgen.gears["r1"], R2_PREFIX, 20), "r2's route in r1's zebra")


def test_lists_stay_while_another_instance_changes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    commit(r1, base_lists())
    commit_top(r1, view([]))
    wait_for(lines_are(r1, V4, ["network %s" % NETWORK], "network"), "the network")
    wait_for(
        lines_are(r1, V4, ["aggregate-address %s" % AGGREGATE], "aggregate-address"),
        "the aggregate",
    )
    wait_for(
        lines_are(
            r1, VPN, ["network %s rd %s label 100" % (VPN_NETWORK, VPN_RD)], "network"
        ),
        "the VPN network",
    )
    wait_for(distance_is(r1, R2_PREFIX, 150), "r2's route at distance 150")
    wait_for(in_zebra(r1, AGGREGATE), "the aggregate in r1's zebra")
    wait_for(r2_has(r2, [NETWORK, AGGREGATE]), "the network and the aggregate at r2")

    commit(r1, family("ipv4-unicast", {"network": [{"prefix": OPENING}]}))
    wait_for(r2_has(r2, [OPENING]), "the opening marker at r2")

    before = versions(r1)
    assert None not in before.values(), "r1 lacks a destination: %s" % before
    updates = updates_from_r1(r2)
    assert updates is not None, "r2 did not answer for its messages from r1"
    routes = settled_zebra(r1)

    for i in range(len(VIEW_NETWORKS)):
        networks = VIEW_NETWORKS[: i + 1]
        commit_top(r1, view(networks))
        wait_for(
            lines_are(r1, V4, ["network %s" % p for p in networks], "network", VIEW),
            "the view's networks in bgpd",
        )

    commit(r1, family("ipv4-unicast", {"network": [{"prefix": CLOSING}]}))
    wait_for(r2_has(r2, [CLOSING]), "the closing marker at r2")

    after = versions(r1)
    assert (
        after == before
    ), "the base instance's destinations at the versions %s, not %s" % (
        after,
        before,
    )
    got = updates_from_r1(r2)
    assert (
        got == updates + 1
    ), "r2 got %s UPDATEs from r1, not the closing marker's one" % (
        None if got is None else got - updates
    )
    assert settled_zebra(r1) == routes, "bgpd gave r1's zebra its IPv4 routes again"
    wait_for(distance_is(r1, R2_PREFIX, 150), "r2's route stays at distance 150")
