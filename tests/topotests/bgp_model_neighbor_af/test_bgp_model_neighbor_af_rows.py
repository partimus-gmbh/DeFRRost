#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The plain rows of a neighbor in its families (one leaf, one setting of
bgpd) and the rows whose owner holds them alone, each through every state
at the group G and its member r2 (AS 65002, route refresh,
passive toward r1): what bgpd runs with, as the classic writer prints it
in the block of the family, and r2's session.

None of them but accept-own and the prefix ORF resets the session: they act on what r1 sends,
replay inbound by a ROUTE-REFRESH (r2 has it) or act on nothing. accept-own
resets each time what r2 resolves to changes (peer_change_reset), where
the session negotiated IPv4 VPN: the routes r2 sent are checked again only
in a new session. Where it did not (neither side has the family, or r1
has it and r2 not) no route of the family can have come and the session
stays (the setting acts at the activation).

The SRv6 leaves of a family are refused at commit at either layer, and
bgpd runs on without them.

Where a setting acts on routes, a module of its own observes the routes
(test_bgp_model_neighbor_af_next_hop.py, _inbound.py, _labeled.py,
_reflector.py); the writer's line is what these rows show.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edit_refused
from neighbor_af_lib import (
    BGP,
    MODULE,
    PASSIVE,
    R1,
    R2,
    after_change,
    backend,
    entry_of,
    established,
    families,
    lines_are,
    loads_ok,
    merge,
    peer,
    put,
    session,
    set_leaf,
    start,
    state_text,
    steps,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

V4 = "address-family ipv4 unicast"
V6 = "address-family ipv6 unicast"
VPN4 = "address-family ipv4 vpn"
N = "neighbor %s " % R2


def flag(line, dflt=False):
    """The lines of an on/off leaf: line printed where it resolves to the
    value other than dflt (unset: dflt)."""
    return (
        lambda resolved: [line] if (resolved is not None and resolved != dflt) else []
    )


def valued(prefix):
    "The lines of a valued leaf: prefix and the value, none where unset."
    return lambda resolved: [] if resolved is None else ["%s %s" % (prefix, resolved)]


# (family block, family container, leaf, on, off, line prefix, lines of the resolved value)
ROWS = [
    (
        V4,
        "ipv4-unicast",
        "keep-pre-policy-routes",
        True,
        False,
        N + "soft-reconfiguration",
        flag(N + "soft-reconfiguration inbound"),
    ),
    (
        V4,
        "ipv4-unicast",
        "send-unchanged/as-path",
        True,
        False,
        N + "attribute-unchanged",
        flag(N + "attribute-unchanged as-path"),
    ),
    (
        V4,
        "ipv4-unicast",
        "send-unchanged/med",
        True,
        False,
        N + "attribute-unchanged",
        flag(N + "attribute-unchanged med"),
    ),
    (
        V4,
        "ipv4-unicast",
        "send-community/standard",
        True,
        False,
        "no " + N + "send-community",
        flag("no " + N + "send-community", dflt=True),
    ),
    (
        V4,
        "ipv4-unicast",
        "send-community/extended-rpki",
        True,
        False,
        N + "send-community extended rpki",
        flag(N + "send-community extended rpki"),
    ),
    (V4, "ipv4-unicast", "upa", True, False, N + "upa", flag(N + "upa")),
    (
        V4,
        "ipv4-unicast",
        "default-originate/enabled",
        True,
        False,
        N + "default-originate",
        flag(N + "default-originate"),
    ),
    (V4, "ipv4-unicast", "weight", 100, 200, N + "weight", valued(N + "weight")),
    (
        V4,
        "ipv4-unicast",
        "advertised-prefix-limit",
        5,
        7,
        N + "maximum-prefix-out",
        valued(N + "maximum-prefix-out"),
    ),
    # 3 is printed without its number (BGP_ALLOWAS_IN_DEFAULT)
    (
        V4,
        "ipv4-unicast",
        "allow-own-as",
        2,
        "origin",
        N + "allowas-in",
        valued(N + "allowas-in"),
    ),
    (
        V4,
        "ipv4-unicast",
        "dampening/enabled",
        True,
        False,
        N + "dampening",
        flag(N + "dampening"),
    ),
    (
        V6,
        "ipv6-unicast",
        "link-local-next-hop-unchanged",
        True,
        False,
        N + "nexthop-local",
        flag(N + "nexthop-local unchanged"),
    ),
]

IDS = [row[1] + "/" + row[2] for row in ROWS]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree():
    return tree_of([{"address": R2, "group": "G"}], [{"name": "G", "remote-as": 65002}])


def test_the_session_comes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    peer(r2, 65002, R1, PASSIVE)
    put(r1, tree())
    wait_for(established(r2, R1), "r2 never reached r1")


@pytest.mark.parametrize("row", ROWS, ids=IDS)
def test_row(tgen, row):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    block, family, leaf, on, off, prefix, lines = row
    data = tree()
    for layer, value, resolved in steps(on, off):
        before = session(r2, R1)
        set_leaf(entry_of(data, layer), "address-family/%s/%s" % (family, leaf), value)
        put(r1, data)
        wait_for(
            lines_are(r1, block, lines(resolved), prefix),
            "%s %s at %s" % (leaf, value, layer),
        )
        after_change(r2, R1, before, False)


def test_dampening_values(tgen):
    "The four values resolve from the layer that writes half-life."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = tree()
    path = "address-family/ipv4-unicast/dampening"
    walk = [
        ("group", {"enabled": True}, [N + "dampening"]),
        (
            "group",
            {
                "enabled": True,
                "half-life": 5,
                "reuse-threshold": 500,
                "suppress-threshold": 1500,
                "max-suppress-time": 25,
            },
            [N + "dampening 5 500 1500 25"],
        ),
        # the member's half-life: the thresholds at their defaults, max 4 times it
        ("neighbor", {"half-life": 10}, [N + "dampening 10"]),
        ("neighbor", {"enabled": False}, []),
        ("neighbor", None, [N + "dampening 5 500 1500 25"]),
        ("group", None, []),
    ]
    for layer, value, lines in walk:
        before = session(r2, R1)
        set_leaf(entry_of(data, layer), path, value)
        put(r1, data)
        wait_for(lines_are(r1, V4, lines, N + "dampening"), "dampening %s" % value)
        after_change(r2, R1, before, False)


def came_back(r2, before):
    """A check: r2's session to r1 is Established again, a later one than
    before (session()): r2 changed its own side and reset it."""

    def check():
        if session(r2, R1)["connections"] <= before["connections"]:
            return "r2: still the session of %s" % before
        return established(r2, R1)()

    return check


def r2_vpn(r2, on):
    """r2 activates (on) or deactivates IPv4 VPN toward r1: r2 resets its
    session for it (no dynamic capability). Waits for the new one."""
    before = session(r2, R1)
    merge(r2, {"neighbor": [dict(families(ipv4_vpn=on), address=R1)]})
    wait_for(came_back(r2, before), "r2's session after IPv4 VPN %s" % on)


def accept_own_walk(r1, r2, data, walk, negotiated):
    """Commit each (layer, value, resolved) of walk: r1 runs with what r2
    resolves to, and r2's session is reset once where that changes and
    the session negotiated IPv4 VPN, else it stays."""
    line = N + "accept-own"
    on = False
    for layer, value, resolved in walk:
        before = session(r2, R1)
        set_leaf(entry_of(data, layer), "address-family/ipv4-vpn/accept-own", value)
        put(r1, data)
        now = resolved is True
        wait_for(
            lines_are(r1, VPN4, [line] if now else [], line),
            "accept-own %s at %s" % (value, layer),
        )
        after_change(r2, R1, before, negotiated and now != on)
        on = now


def test_accept_own_resets(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = tree()
    # neither side has IPv4 VPN
    accept_own_walk(r1, r2, data, steps(True, False), False)
    # both have it: r1's activation resets the session once
    r2_vpn(r2, True)
    before = session(r2, R1)
    set_leaf(
        entry_of(data, "neighbor"), "address-family/ipv4-vpn/admin-state", "enable"
    )
    put(r1, data)
    after_change(r2, R1, before, True)
    accept_own_walk(r1, r2, data, steps(True, False), True)
    # r1 has it, r2 not
    r2_vpn(r2, False)
    accept_own_walk(
        r1, r2, data, [("neighbor", True, True), ("neighbor", None, None)], False
    )


def orf_seen(r2, send, receive):
    """A check: r2's session to r1 is Established and r2 holds the prefix
    ORF r1 advertised for IPv4 unicast: send, receive, both or none."""

    def check():
        out = json.loads(r2.vtysh_cmd("show bgp neighbor %s json" % R1))
        nb = out.get(R1)
        if not nb or nb.get("bgpState") != "Established":
            return "r2: no session to r1: %s" % out
        af = nb.get("addressFamilyInfo", {}).get("ipv4Unicast")
        if af is None:
            return "r2: no IPv4 unicast toward r1: %s" % nb
        orf = af.get("afDependentCap", {}).get("orfPrefixList", {})
        got = (orf.get("sendMode"), orf.get("recvMode"))
        want = ("received" if send else None, "received" if receive else None)
        return None if got == want else "r2 holds ORF %s, not %s" % (got, want)

    return check


def orf_line(send, receive):
    "The writer's line of the prefix ORF r1 runs with toward r2."
    if not (send or receive):
        return []
    mode = "both" if send and receive else ("send" if send else "receive")
    return [N + "capability orf prefix-list " + mode]


@pytest.mark.parametrize("leaf", ["send", "receive"])
def test_orf_prefix_list_resets(tgen, leaf):
    """Each leaf of the prefix ORF through every state at G and r2: r2
    holds what r1 resolves to, and the session (no dynamic capability) is
    reset once where that changes, else it stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = tree()
    on = False
    for layer, value, resolved in steps(True, False):
        before = session(r2, R1)
        set_leaf(
            entry_of(data, layer),
            "address-family/ipv4-unicast/orf-prefix-list/%s" % leaf,
            value,
        )
        put(r1, data)
        now = resolved is True
        send, receive = (now, False) if leaf == "send" else (False, now)
        what = "orf %s %s at %s" % (leaf, value, layer)
        wait_for(lines_are(r1, V4, orf_line(send, receive), N + "capability"), what)
        after_change(r2, R1, before, now != on)
        wait_for(orf_seen(r2, send, receive), what)
        on = now


def test_orf_prefix_list_leaves_add_up(tgen):
    """send from G and receive from r2 make both, one reset per change; a
    change of the other leaf alone keeps what the first one gives."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = tree()
    path = "address-family/ipv4-unicast/orf-prefix-list/"
    walk = [
        ("group", "send", True, (True, False)),
        ("neighbor", "receive", True, (True, True)),
        ("group", "send", None, (False, True)),
        ("neighbor", "send", True, (True, True)),
        ("neighbor", "receive", None, (True, False)),
        ("neighbor", "send", None, (False, False)),
    ]
    for layer, leaf, value, (send, receive) in walk:
        before = session(r2, R1)
        set_leaf(entry_of(data, layer), path + leaf, value)
        put(r1, data)
        what = "orf %s %s at %s" % (leaf, value, layer)
        wait_for(lines_are(r1, V4, orf_line(send, receive), N + "capability"), what)
        after_change(r2, R1, before, True)
        wait_for(orf_seen(r2, send, receive), what)


NOT_BUILT = "this setting is not built yet in bgpd, remove it from the configuration"
LAYER_PATHS = {
    "group": BGP + "/group[name='G']",
    "neighbor": BGP + "/neighbor[address='%s']" % R2,
}

# (family container, leaf, value): bgpd builds no SRv6, a value written
# false counts too
SRV6_LEAVES = [
    ("ipv4-vpn", "encapsulation-srv6", True),
    ("ipv4-vpn", "encapsulation-mpls", True),
    ("ipv6-vpn", "encapsulation-srv6", False),
    ("ipv6-vpn", "encapsulation-mpls", False),
    ("ipv4-unicast", "encapsulation", "srv6"),
    ("ipv6-unicast", "encapsulation", "srv6-relax"),
]


def no_encapsulation(r1):
    "bgpd runs r1's instance without any encapsulation line."
    lines = state_text(r1).splitlines()
    assert "router bgp 65001" in lines, lines
    assert not [line for line in lines if "encapsulation" in line], lines


@pytest.mark.parametrize(
    "family,leaf,value", SRV6_LEAVES, ids=[row[0] + "/" + row[1] for row in SRV6_LEAVES]
)
def test_srv6_leaf_refused(tgen, family, leaf, value):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    path = "address-family/%s/%s" % (family, leaf)
    for layer, at in LAYER_PATHS.items():
        data = tree()
        set_leaf(entry_of(data, layer), path, value)
        edit_refused(
            r1,
            "replace",
            BGP,
            {MODULE: data},
            "%s/%s: %s" % (at, path, NOT_BUILT),
            BGP,
            lambda: no_encapsulation(r1),
        )
