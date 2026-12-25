#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ipv6-only of an interface neighbor, unset, true, false and unset
again, as r2 sees it. r1 (bgpd --model) has the interface neighbor r1-eth1
on a /31 link. r2 has two address neighbors for r1 there: its
IPv4 address 10.0.0.0 and its IPv6 link-local address. r1's interface
neighbor talks to exactly one of them, and r2 shows which: the IPv4 one
where ipv6-only is unset or false (bgpd derives the IPv4 address of the
other end of a /31), the link-local one where it is true. Extended next
hop comes with the IPv6 connection only (bgp_connection_enhe_af_adv(),
bgpd/bgpd.h).

A change between true and false resets the session once (Cease "other
configuration change" at the neighbor of r2 that had it); false to unset
changes nothing (unset is false): r2's session stays.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import (
    CONFIG_CHANGE,
    R1_V4,
    link_local,
    start_two_links,
    talks,
    told,
)
from neighbor_lib import (
    INSTANCE,
    backend,
    commit,
    loads_ok,
    not_established,
    peer_tree,
    remove,
    session,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_IF = "r1-eth1"
IFACE = "/interface-neighbor[interface='%s']" % R1_IF


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def r1_link_local(r1):
    "r1's link-local address on r1-eth1, once it is usable."
    found = {}

    def check():
        found["addr"] = link_local(r1, R1_IF)
        return None if found["addr"] else "r1 has no link-local address yet"

    wait_for(check, "r1 has no link-local address on %s" % R1_IF)
    return found["addr"]


def ipv6_only(r1, value):
    "r1's interface neighbor with ipv6-only value."
    commit(r1, {"interface-neighbor": [{"interface": R1_IF, "ipv6-only": value}]})


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_unset_the_session_runs_over_ipv4(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    lla = r1_link_local(r1)
    commit(
        r2,
        peer_tree(
            65002,
            {"address": R1_V4},
            tree={
                "neighbor": [
                    {
                        "address": lla,
                        "remote-as": 65001,
                        "transport": {"bind-interface": "r2-eth1"},
                        "timers": {"connect-retry": 1},
                    }
                ]
            },
        ),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["interface-neighbor"] = [{"interface": R1_IF, "remote-as": 65002}]
    commit(r1, tree)
    wait_for(talks(r2, R1_V4, False), "r1 never reached r2 over IPv4", count=90)
    wait_for(not_established(r2, lla), "r1 reached r2 over link-local")


def test_true_the_session_moves_to_link_local(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    lla = r1_link_local(r1)
    before = session(r2, R1_V4)
    ipv6_only(r1, True)
    wait_for(told(r2, R1_V4, before, CONFIG_CHANGE), "r2 was not told once")
    wait_for(talks(r2, lla, True), "r1 never reached r2 over link-local", count=90)
    wait_for(not_established(r2, R1_V4), "the IPv4 session came back")


def test_false_the_session_moves_back_to_ipv4(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    lla = r1_link_local(r1)
    before = session(r2, lla)
    ipv6_only(r1, False)
    wait_for(told(r2, lla, before, CONFIG_CHANGE), "r2 was not told once")
    wait_for(talks(r2, R1_V4, False), "r1 never reached r2 over IPv4", count=90)
    wait_for(not_established(r2, lla), "the link-local session came back")


def test_unset_again_keeps_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    remove(r1, IFACE + "/ipv6-only")
    wait_for(stays_up(r2, R1_V4, before), "false to unset touched the session")
