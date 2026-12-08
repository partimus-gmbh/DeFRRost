#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
addpath of a neighbor in a family.

r1 runs mgmtd and bgpd in model mode (AS 65001); r2 (AS 65002) on s1, r3
(AS 65003) and r4 (AS 65004) on s2 run a classic bgpd. r3 and r4 both send
r1 203.0.113.0/24: r1 has two paths of it. r2 is passive toward r1 and
exchanges IPv4 and IPv6 unicast with it.

- send all: r2 gets both paths from r1, each with its own path ID; one
  Cease (the type is in the OPEN).
- send best-selected 1 (a new type: one Cease), then 2 (the count is not in
  the OPEN: the session stays): both paths.
- send through its states at the peer-group G and its member r2 (all,
  best-per-neighbor-as, unset): what bgpd runs with, one Cease per change
  of the resolved type, none where it stays.
- receive through its states at G and r2: r2 sees r1 advertise receive or
  not, one Cease per change of the resolved value.
- receive-paths-limit set, changed, removed: r2 holds the limit r1
  announces; without the dynamic capability each change is one Cease (the
  peer holds what a start on the tree gives it).
- IPv4 unicast to labeled unicast with send all in one commit: r2 sees in
  r1's OPEN labeled unicast with addpath send and no unicast, as after a
  cold start (same_tree()). r2 moves from IPv4 unicast to labeled unicast
  first: it takes addpath of an active family only
  (bgp_capability_addpath()), and classic bgpd refuses both active.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import Topogen
from neighbor_af_lib import (
    R1,
    R1_S2,
    R2,
    after_change,
    backend,
    classic,
    classic_peer,
    entry_of,
    established,
    lines_are,
    loads_ok,
    log_since,
    neighbor,
    paths,
    put,
    same_tree,
    session,
    set_leaf,
    steps,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R3 = "198.51.100.3"
R4 = "198.51.100.4"
PREFIX = "203.0.113.0/24"
V4 = "address-family ipv4 unicast"
ADDPATH = "neighbor %s addpath" % R2
DISABLE_RX = "neighbor %s disable-addpath-rx" % R2
SOURCES = [
    {"address": R3, "remote-as": 65003},
    {"address": R4, "remote-as": 65004},
]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model; r2 on s1, r3 and r4 on s2 with r1, classic."
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r3", "r4")}, request.module.__name__
    )
    tgen.start_topology()
    for name, router in tgen.routers().items():
        if name == "r1":
            router.load_frr_config(extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config(extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def tree(v4=None, group=None, families=None):
    """r1's tree: r3, r4, and r2 with the leaves v4 in IPv4 unicast and IPv6
    unicast enabled; group: r2 a member of G with the leaves group in IPv4
    unicast; families: r2's families instead."""
    if families is None:
        families = {
            "ipv4-unicast": dict(v4 or {}),
            "ipv6-unicast": {"admin-state": "enable"},
        }
    entry = {"address": R2, "address-family": families}
    groups = None
    if group is None:
        entry["remote-as"] = 65002
    else:
        entry["peer-group"] = "G"
        groups = [
            {"name": "G", "remote-as": 65002, "address-family": {"ipv4-unicast": group}}
        ]
    result = tree_of([entry] + SOURCES, groups)
    result["best-path"] = {"med": {"deterministic": True}}
    return result


def r2_paths(r2):
    "r2's paths of PREFIX from r1: (AS_PATH, addpath ID or None), sorted."
    got = []
    for path in paths(r2, PREFIX):
        if path.get("peer", {}).get("peerId") != R1:
            continue
        got.append((path.get("aspath", {}).get("string"), path.get("addpathRxId")))
    return sorted(got, key=lambda item: str(item))


def one_path(r2):
    "A check: r2 has one path of PREFIX from r1, without a path ID."

    def check():
        got = r2_paths(r2)
        if len(got) == 1 and not got[0][1]:
            return None
        return "r2's paths from r1: %s" % got

    return check


def both_paths(r2):
    "A check: r2 has the paths of r3 and r4 from r1, with two path IDs."

    def check():
        got = r2_paths(r2)
        ids = [path_id for _, path_id in got]
        aspaths = [aspath for aspath, _ in got]
        if (
            aspaths == ["65001 65003", "65001 65004"]
            and all(ids)
            and len(set(ids)) == 2
        ):
            return None
        return "r2's paths from r1: %s" % got

    return check


def r2_capabilities(r2):
    "What r2 holds of r1's capabilities: its families, addpath and paths limits."
    caps = neighbor(r2, R1).get("neighborCapabilities", {})
    return {
        "families": caps.get("multiprotocolExtensions"),
        "addpath": caps.get("addPath"),
        "limits": caps.get("pathsLimit"),
    }


def test_the_paths_come(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    for name, local_as in (("r3", 65003), ("r4", 65004)):
        classic_peer(
            tgen.gears[name],
            local_as,
            R1_S2,
            " address-family ipv4 unicast\n"
            "  network %s\n"
            " exit-address-family\n" % PREFIX,
        )
    classic_peer(
        r2,
        65002,
        R1,
        " neighbor %s passive\n"
        " address-family ipv6 unicast\n"
        "  neighbor %s activate\n"
        " exit-address-family\n" % (R1, R1),
    )
    put(r1, tree())
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(one_path(r2), "the best path alone")


def test_send_all(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree({"addpath": {"send": "all"}}))
    after_change(r2, R1, before, True)
    wait_for(both_paths(r2), "all paths")


def test_send_best_selected(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for count, reset in ((1, True), (2, False)):
        before = session(r2, R1)
        put(
            r1,
            tree({"addpath": {"send": "best-selected", "best-selected-count": count}}),
        )
        wait_for(
            lines_are(r1, V4, ["%s-tx-best-selected %d" % (ADDPATH, count)], ADDPATH),
            "best-selected %d in bgpd" % count,
        )
        after_change(r2, R1, before, reset)
        wait_for(both_paths(r2), "the best path and the next one")


def test_send_steps(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    lines = {
        None: [],
        "all": [ADDPATH + "-tx-all-paths"],
        "best-per-neighbor-as": [ADDPATH + "-tx-bestpath-per-AS"],
    }
    current = tree({}, {})
    before = session(r2, R1)
    put(r1, current)
    wait_for(lines_are(r1, V4, [], ADDPATH), "no addpath")
    # best-selected went: one Cease
    after_change(r2, R1, before, True)
    was = None
    for layer, value, resolved in steps("all", "best-per-neighbor-as"):
        before = session(r2, R1)
        entry = entry_of(current, layer)["address-family"]["ipv4-unicast"]
        set_leaf(entry, "addpath/send", value)
        put(r1, current)
        wait_for(
            lines_are(r1, V4, lines[resolved], ADDPATH),
            "send %s at %s" % (value, layer),
        )
        after_change(r2, R1, before, resolved != was)
        was = resolved
    wait_for(one_path(r2), "the best path alone again")


def rx_seen(r2, want):
    "A check: r2 sees r1 advertise addpath receive in IPv4 unicast, or not."

    def check():
        got = (r2_capabilities(r2)["addpath"] or {}).get("ipv4Unicast", {}).get(
            "rxReceived"
        ) is True
        return None if got == want else "r2 sees receive %s, not %s" % (got, want)

    return check


def test_receive_steps(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    current = tree({}, {})
    before = session(r2, R1)
    put(r1, current)
    after_change(r2, R1, before, False)
    wait_for(rx_seen(r2, True), "receive where unset")
    was = True
    for layer, value, resolved in steps(False, True):
        before = session(r2, R1)
        entry = entry_of(current, layer)["address-family"]["ipv4-unicast"]
        set_leaf(entry, "addpath/receive", value)
        put(r1, current)
        now = True if resolved is None else resolved
        wait_for(
            lines_are(r1, V4, [] if now else [DISABLE_RX], DISABLE_RX),
            "receive %s at %s" % (value, layer),
        )
        after_change(r2, R1, before, now != was)
        wait_for(rx_seen(r2, now), "r2's view of receive %s at %s" % (value, layer))
        was = now


def limit_seen(r2, want):
    "A check: r2 holds the limit want (None: none) that r1 announces in IPv4 unicast."

    def check():
        got = (
            (r2_capabilities(r2)["limits"] or {})
            .get("ipv4Unicast", {})
            .get("receivedPathsLimit")
        )
        return None if got == want else "r2 holds %s, not %s" % (got, want)

    return check


def test_receive_paths_limit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree())
    after_change(r2, R1, before, False)
    for limit in (5, 6, None):
        before = session(r2, R1)
        put(r1, tree({"addpath": {"receive-paths-limit": limit}} if limit else {}))
        after_change(r2, R1, before, True)
        wait_for(limit_seen(r2, limit), "the limit %s at r2" % limit)


def test_unicast_to_labeled_unicast(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree({"addpath": {"send": "all"}}))
    after_change(r2, R1, before, True)
    # r2 in IPv4 labeled unicast instead of unicast: r2 resets the session
    connections = session(r2, R1)["connections"]
    classic(
        r2,
        "router bgp 65002\n"
        " address-family ipv4 unicast\n"
        "  no neighbor %s activate\n"
        " exit-address-family\n"
        " address-family ipv4 labeled-unicast\n"
        "  neighbor %s activate\n"
        " exit-address-family\n" % (R1, R1),
    )

    def r2_back():
        got = session(r2, R1)["connections"]
        if got > connections and established(r2, R1)() is None:
            return None
        return "r2 had %s sessions with r1, before %s" % (got, connections)

    wait_for(r2_back, "r2 not back in IPv4 labeled unicast")
    before = session(r2, R1)
    put(
        r1,
        tree(
            families={
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv4-labeled-unicast": {
                    "admin-state": "enable",
                    "addpath": {"send": "all"},
                },
                "ipv6-unicast": {"admin-state": "enable"},
            }
        ),
    )
    after_change(r2, R1, before, True)

    def labeled_in_open():
        caps = r2_capabilities(r2)
        families = caps["families"] or {}
        addpath = (caps["addpath"] or {}).get("ipv4LabeledUnicast", {})
        # both advertise IPv4 labeled unicast; r1 no IPv4 unicast (no
        # "received" in it, r2 has none either)
        unicast = families.get("ipv4Unicast", {})
        if (
            families.get("ipv4LabeledUnicast", {}).get("advertisedAndReceived") is True
            and "received" not in unicast
            and "advertisedAndReceived" not in unicast
            and addpath.get("txReceived") is True
        ):
            return None
        return "r2 holds of r1's OPEN: %s" % caps

    wait_for(labeled_in_open, "labeled unicast with addpath send in r1's OPEN")
    same_tree(
        tgen,
        lambda: r2_capabilities(r2),
        "r1's OPEN at r2",
        (("r2", R1), ("r3", R1_S2), ("r4", R1_S2)),
    )


def test_no_reset_beyond_the_plan(tgen):
    "Every reset a setter of the commits recorded was planned (bgp_session_hold.c)."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    beyond = [
        line for line in log_since(tgen.gears["r1"], 0) if "beyond the plan's" in line
    ]
    assert beyond == [], beyond
