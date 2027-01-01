#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#

"""
The leaf that serves a port-active segment loses LACP with the server, and its link stays up.

- It gives the role to the other leaf, which is announced, whichever of the two does not hear
  the other one. It takes the role back when they hear each other.
- When nobody hears the server each leaf gives the role away once at most.
- A leaf that is alone keeps the role, until another one comes. It is alone beside a node that hosts
  are reached by and that has no Ethernet Segment route.
- A leaf whose bgpd restarts gracefully while the other leaf goes does not give the role away.
- With non-revertive the other leaf keeps the role.
- With link-hold admin-down the silent link goes down, and the role stays where it is.
- No route says whether the other leaf hears the server. So two cases stay as they are: a leaf that
  has never heard the server on its link keeps the role, as it does for a server without LACP. And
  so does one that is back because nobody else was there, if the other one returns before the
  election.
"""

import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import late_host as host
import lost_host as lost
from lib import topotest
from lib.evpn_segment import link_hold_ok, no_segment_ok
from lib.topogen import get_topogen
from port_active import (
    MEMBER,
    VTEP,
    announced,
    configured,
    lab,
    signalled,
    start_daemons,
    within,
    zebra_es,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

RATE = "fast"


@pytest.fixture(scope="module", autouse=True)
def tgen(request):
    made = lab(request.module.__name__, "lacp", rate=RATE)
    yield made
    made.stop_topology()


@pytest.fixture(autouse=True)
def back():
    "leaf1 serves in front of the case, and what the case has changed goes back."
    host.in_order()
    yield
    host.as_ever()
    for leaf in MEMBER:
        link_hold_ok(get_topogen().gears[leaf], None)
        lost.host_link(leaf, "up")
        configured(leaf)
    # a leaf that has not heard the server takes the role back behind a new link alone
    lost.host_link("leaf1", "down")
    topotest.sleep(1, "the link to leaf1 is away")
    lost.host_link("leaf1", "up")


@pytest.mark.parametrize("way", lost.WAYS)
def test_the_role_goes_to_a_leaf_that_hears_the_server(way, record_property):
    lost.the_role_moves(way, RATE, record_property)


def test_nobody_hears_the_server(record_property):
    lost.nobody_hears(RATE, record_property)


def test_a_leaf_that_is_alone_keeps_the_role():
    lost.host_link("leaf2", "down")
    within(10, lambda: announced("leaf1"), "leaf1 is alone")
    host.lacp_lost(True)
    lost.stays("leaf1", 15, "leaf1 is alone and hears nobody")
    lost.host_link("leaf2", "up")
    within(15, lambda: host.serves_the_host("leaf2"), "leaf2 is back, and serves")


def test_a_leaf_that_boots_gets_the_role():
    "It is the one with the lower preference."
    configured("leaf1", preference=50)
    within(15, lambda: host.serves_the_host("leaf2"), "leaf2 serves")
    host.node_ends()
    within(30, lambda: announced("leaf2"), "leaf2 is alone")
    host.lacp_lost(True, leaf="leaf2")
    lost.stays("leaf2", 10, "leaf2 is alone and hears nobody")
    host.node_boots(RATE)
    within(90, lambda: host.serves_the_host("leaf1"), "leaf1 is there, and serves")


def test_non_revertive():
    for leaf in MEMBER:
        configured(leaf, non_revertive=True)
    host.in_order()
    host.lacp_lost(True)
    within(8, lambda: host.serves_the_host("leaf2"), "leaf2 serves")
    host.lacp_lost(False)
    within(
        lost.SPEAKS, lambda: announced("leaf1", "leaf2"), "leaf1 hears the server again"
    )
    lost.stays("leaf2", 10, "both leaves hear the server")


def test_link_hold_admin_down():
    link_hold_ok(get_topogen().gears["leaf1"], "admin-down")
    host.lacp_lost(True)
    within(8, lambda: host.serves_the_host("leaf2"), "leaf2 serves")
    within(15, lambda: "up" if host.link_is_up() else None, "the link goes down")
    lost.stays("leaf2", 25, "the link to leaf1 is down")
    assert announced("leaf2") is None, announced("leaf2")
    assert not zebra_es("leaf1").get("canServe"), zebra_es("leaf1")
    lost.host_link("leaf2", "down")
    host.lacp_lost(False)
    within(lost.SPEAKS, lambda: host.serves_the_host("leaf1"), "leaf1 is alone")


def test_a_leaf_that_never_heard_the_server_keeps_the_role():
    lost.leaves_come_up_deaf()
    within(10, lambda: host.serves("leaf1"), "leaf1 serves")
    lost.stays("leaf1", 15, "leaf2 alone hears the server")


def test_the_other_leaf_is_back_before_the_election():
    """The election waits 3 s for other nodes. leaf2 keeps its link, so that it does not wait for
    LACP of the server for most of that time."""
    host.lacp_lost(True)
    within(8, lambda: host.serves_the_host("leaf2"), "leaf2 serves")
    no_segment_ok(get_topogen().gears["leaf2"], "es1")
    within(5, lambda: announced("leaf1"), "leaf1 is back")
    configured("leaf2")
    within(10, lambda: host.serves("leaf1"), "leaf1 is elected")
    within(10, lambda: announced("leaf1", "leaf2"), "leaf2 is back")
    lost.stays("leaf1", 15, "leaf2 alone hears the server")
    # one more that comes is another word
    host.cmd("leaf2", "ip link set leaf2-eth1 down")
    within(5, lambda: announced("leaf1"), "leaf1 is alone")
    host.cmd("leaf2", "ip link set leaf2-eth1 up")
    within(15, lambda: host.serves_the_host("leaf2"), "leaf2 serves")


def test_a_next_hop_that_can_not_be_elected_gets_no_role():
    "leaf1 gives the role to leaf2 alone, and has it back when leaf2 goes."
    with lost.NextHopAlone():
        lost.host_link("leaf2", "down")
        within(10, lambda: announced("leaf1"), "leaf1 is alone")
        host.lacp_lost(True)
        lost.stays("leaf1", 15, "the other node can not be elected")
        lost.host_link("leaf2", "up")
        within(15, lambda: host.serves_the_host("leaf2"), "leaf2 is back, and serves")
        lost.host_link("leaf2", "down")
        within(15, lambda: host.serves("leaf1"), "leaf1 is back without LACP")


def test_a_port_comes_up_beside_a_next_hop_that_can_not_be_elected():
    with lost.NextHopAlone():
        host.lacp_lost(True)
        for leaf in MEMBER:
            lost.host_link(leaf, "down")
        within(30, announced, "no leaf is announced")
        lost.host_link("leaf1", "up")
        within(15, lambda: host.serves("leaf1"), "leaf1 serves without LACP")


def test_the_other_leaf_goes_while_bgpd_restarts():
    """leaf1 restarts bgpd gracefully and has lost LACP. Its VLANs are closed without a
    bgpd. It does not give the port away to leaf2, which is gone, and serves again."""
    host.graceful(True)
    try:
        host.in_order()
        before = lost.given_away("leaf1")
        assert signalled("leaf1", "bgpd", signal.SIGKILL)
        lost.host_link("leaf2", "down")
        host.lacp_lost(True)
        topotest.sleep(lost.LOST[RATE] + 2, "bgpd is away, and LACP is lost")
        vteps = [vtep["vtep"] for vtep in zebra_es("leaf1").get("vteps", [])]
        assert vteps == [VTEP["leaf2"]], vteps
        start_daemons("leaf1", "bgpd")
        within(30, lambda: host.serves("leaf1"), "leaf1 serves")
        lost.stays("leaf1", 5, "leaf1 is alone")
        assert lost.given_away("leaf1") == before, "leaf1 has given the port away"
        lost.host_link("leaf2", "up")
        within(15, lambda: host.serves_the_host("leaf2"), "leaf2 is back, and serves")
        assert lost.given_away("leaf1") == before + 1, "this is how zebra says it"
    finally:
        host.graceful(False)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
