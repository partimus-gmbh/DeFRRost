#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A host moves from one leaf to another and keeps its MAC and its addresses.

The leaf where it comes to has the route of the other one, so it has a row for
the address with the very MAC that the host says. The kernel changes nothing in
the row then and tells nobody. The leaf asks the host as soon as the MAC is at a
port of its own, and announces the address with the answer.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen

from host_move_common import (
    HOST,
    MAC,
    SOON,
    SVI,
    add_address,
    announced,
    asked,
    check_behind,
    check_nobody,
    expect_behind,
    expect_mac,
    host_goes_to,
    host_lives_at,
    kernel_row,
    move,
    speak,
    start,
    zebra_mac,
    zebra_neighbor,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# zebra's start is over long before, seconds
START_OVER = 150


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod)


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(name="family", params=list(HOST))
def fixture_family(request):
    "The host is behind pe1, and both leaves know."
    host_lives_at("pe1")
    return request.param


def test_host_moves(family):
    host_goes_to("pe2", family)


def test_host_moves_back(family):
    host_goes_to("pe2", family)
    host_goes_to("pe1", family)


def test_ten_moves(family):
    for _ in range(5):
        host_goes_to("pe2", family)
        host_goes_to("pe1", family)


def test_ten_moves_without_a_pause(family):
    "Each move comes as soon as the leaf has heard the host, whatever is under way."
    for _ in range(5):
        for leaf in ("pe2", "pe1"):
            move(leaf)
            speak(family)
            expect_mac(leaf)
    expect_behind("pe1", family)


@pytest.mark.parametrize("what", ["rarp", "data"])
def test_host_does_not_ask(family, what):
    """The leaf hears the MAC alone: the hypervisor speaks for a guest that has
    moved, or the guest goes on sending to the gateway it knows."""
    move("pe2")
    speak(family, what)
    expect_behind("pe2", family)


@pytest.mark.parametrize(
    "what,announced",
    [("garp-request", "ipv4"), ("garp-reply", "ipv4"), ("advertise", "ipv6")],
)
def test_host_announces_itself(what, announced):
    "It says its address with the MAC that the row has already."
    host_lives_at("pe1")
    move("pe2")
    speak(announced, what)
    expect_behind("pe2", announced)


def never_announced(leaf, family, looks, end=lambda: False):
    "The leaf's bgpd has no route of its own for the address, look by look."
    for _ in range(looks):
        assert not announced(leaf, family), "nobody has answered for the address"
        if end():
            return True
        topotest.sleep(0.1)
    return False


@pytest.mark.parametrize("told", [False, True], ids=["quiet", "row-is-told"])
def test_host_without_the_address(family, told):
    """The host gives the address up on its way. Nobody answers for it, so no
    leaf announces it at any time, and pe2 has nothing left of it. zebra does not
    hear of its own question. It does if another program changes the row."""
    tgen = get_topogen()
    assert announced("pe1", family), "the route of a host here is found"
    tgen.net["h1"].cmd_raises("ip addr flush dev bond0")
    try:
        move("pe2")
        speak(family, "rarp")
        if told:
            assert never_announced("pe2", family, 50, lambda: asked("pe2", family))
            # a change of the flag, whatever it was: the kernel tells of it
            flag = "" if "router" in kernel_row("pe2", HOST[family]) else "router"
            tgen.net["pe2"].cmd_raises(
                "ip neigh change %s lladdr %s dev %s nud probe %s"
                % (HOST[family], MAC, SVI, flag)
            )
        never_announced("pe2", family, 60)
        topotest.expect_within(lambda: check_nobody("pe2", family), None, SOON)
        never_announced("pe2", family, 5)
    finally:
        for each in HOST:
            add_address(each)


def check_static(leaf):
    mac = zebra_mac(leaf)
    return None if mac.get("stickyMac") else "%s: %s" % (leaf, mac)


def test_static_host_does_not_move(family):
    """pe1 has the MAC as static: the host is heard at pe2 and stays pe1's. The row
    of the route stays, and nobody is asked."""
    tgen = get_topogen()
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    entry = "%s dev pe1-eth1 master" % MAC
    pe1.cmd_raises("bridge fdb replace %s static sticky" % entry)
    try:
        topotest.expect_within(lambda: check_static("pe2"), None, SOON)
        row = kernel_row("pe2", HOST[family])
        move("pe2")
        speak(family)
        for _ in range(10):
            topotest.sleep(0.5)
            assert zebra_mac("pe2").get("type") == "remote", zebra_mac("pe2")
            assert zebra_neighbor("pe2", HOST[family])["type"] == "remote"
            assert kernel_row("pe2", HOST[family]) == row
    finally:
        pe1.cmd_raises("bridge fdb del %s" % entry)
        pe2.cmd("bridge fdb del %s dev pe2-eth1 master" % MAC)


def test_host_comes_while_zebra_is_away(family):
    """zebra of pe2 is killed and the host comes there. The rows of the route
    are left in the kernel, and the host's request changes nothing in them. It
    goes on sending to the gateway it knows, and asks for nothing any more."""
    tgen = get_topogen()
    kill_router_daemons(tgen, "pe2", ["zebra"], save_config=False)
    try:
        move("pe2")
        speak(family)
    finally:
        start_router_daemons(tgen, "pe2", ["zebra"])

    def check():
        speak(family, "data")
        return check_behind("pe2", family)

    topotest.expect_within(check, None, START_OVER, wait=2)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
