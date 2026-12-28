#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The sequence number of a host that a node of the segment had reported and that
leaf1 hears now (RFC 7432 section 15): with the same ESI it is no move. leaf2 has
no segment and its cable to the switch is out, the other node is the scripted
peer.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from downstream import ES_PORT, TRUNK, run
from hosts_cases import forget_all, stays
from hosts_lab import (
    has_rows,
    host_at,
    hosts,
    no_rows,
    other_segment,
    peer_route,
    routes_of,
    says_to,
    shown,
    talking,
    zebra_has,
)
from mode_lab import (
    ESI,
    PEER,
    VLANS,
    announce,
    configure,
    lab,
    member,
    members_are,
    no_segment,
    sessions,
    within,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


OTHER = "03:44:38:39:ff:ff:03:00:00:03"
SEQUENCE = 3


@pytest.fixture(name="leaf1")
def fixture_leaf1(tgen):
    "leaf1 without a host, the peer without a route."
    leaf1 = tgen.gears["leaf1"]
    no_segment(tgen.gears["leaf2"])
    run(tgen.gears["sw"], "ip link set %s down" % TRUNK["leaf2"])
    yield leaf1
    # a host the peer had too would wait for its timer
    no_segment(leaf1)
    forget_all(tgen)


def takes(leaf):
    state = shown(leaf, 10)
    return None if state == "taken" else "hosts are %s" % state


def heard_behind(tgen, leaf1, number, mode, behind, ip):
    """The peer reports a host with SEQUENCE, then it talks at leaf1's port.
    Returns the number in leaf1's route."""
    host = hosts(10, 1, number)[0]
    configure(leaf1, **({"mode": mode} if mode else {}))
    within(60, sessions(tgen, "leaf1"), "the sessions of leaf1")
    esi = {"same": ESI, "other": OTHER, "none": None}[behind]
    node = member(mode == "single-active")
    if behind == "other":
        node += other_segment(OTHER, VLANS)
    address = "10.10.10.%d" % (100 + number) if ip else None
    announce(tgen, node, [peer_route(host, SEQUENCE, address, esi)])
    within(20, members_are(tgen, "leaf1", PEER), "the segment")
    within(20, zebra_has(leaf1, [host], "remote", "local"), "zebra has the peer's host")
    if ip:
        # leaf1 hears of the address first
        run(
            leaf1,
            "ip neigh replace %s lladdr %s dev vlan10 nud reachable"
            % (address, host[1]),
        )
    if mode == "single-active":
        # until then no host is taken there
        within(20, lambda: takes(leaf1), "leaf1 has the VLAN open")
    says_to(tgen, "leaf1", host)
    found = {}

    def reported():
        mine = routes_of(tgen, 10).get(host[1], {})
        found.update({k: v for k, v in mine.items() if k[0] == "leaf1"})
        entry = host_at(leaf1, host)
        if entry.get("type") != "local" or not found:
            return "%s, zebra of leaf1 has %s" % (mine, entry)
        return None

    within(10, reported, "leaf1 reports the host")
    stays(reported, "leaf1 reports the host", 2)
    if ip:
        leaf1.run("ip neigh del %s dev vlan10" % address)
    numbers = set(found.values())
    assert len(numbers) == 1, found
    return numbers.pop()


@pytest.mark.parametrize("ip", (False, True), ids=("mac", "address"))
@pytest.mark.parametrize("behind", ("other", "none"))
@pytest.mark.parametrize(
    "mode", (None, "single-active"), ids=("unset", "single-active")
)
def test_a_move_counts(tgen, leaf1, mode, behind, ip):
    "The host was behind another segment or behind none: one more."
    number = 71 + 4 * (behind == "none") + 2 * ip + (mode is not None)
    assert heard_behind(tgen, leaf1, number, mode, behind, ip) == SEQUENCE + 1


@pytest.mark.parametrize("ip", (False, True), ids=("mac", "address"))
@pytest.mark.parametrize(
    "mode", (None, "single-active"), ids=("unset", "single-active")
)
def test_same_segment_is_no_move(tgen, leaf1, mode, ip):
    "The host was behind this segment: the number of the peer."
    number = 81 + 2 * ip + (mode is not None)
    assert heard_behind(tgen, leaf1, number, mode, "same", ip) == SEQUENCE


@pytest.mark.parametrize(
    "mode", (None, "single-active"), ids=("unset", "single-active")
)
def test_a_route_without_a_way_takes_the_row_along(tgen, leaf1, mode):
    """The host moves to a segment that has no node here: zebra has no way to it, and
    still the port of before has no row of it."""
    host = hosts(10, 1, 91 + (mode is not None))[0]
    configure(leaf1, **({"mode": mode} if mode else {}))
    within(60, sessions(tgen, "leaf1"), "the sessions of leaf1")
    announce(tgen, member(mode == "single-active"))
    within(20, members_are(tgen, "leaf1", PEER), "the segment")
    # a VLAN that opens takes the host with its next frame
    with talking(tgen, host):
        within(20, zebra_has(leaf1, [host], "local", port=ES_PORT), "leaf1 has it")
    within(5, has_rows(leaf1, [host]), "the bridge has it at the port")
    announce(
        tgen,
        member(mode == "single-active"),
        [peer_route(host, SEQUENCE, None, OTHER)],
    )
    within(20, zebra_has(leaf1, [host], "remote"), "the host has moved")
    within(3, no_rows(leaf1, [host]), "the row of the port has gone")
