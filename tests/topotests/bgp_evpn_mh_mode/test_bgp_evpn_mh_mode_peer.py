#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
leaf1 beside a node of its segment that says single-active in its A-D per ES
route (RFC 7432 8.2.1), a scripted peer. leaf2 has no segment here and its
cable to the switch is out. Only the last cases give leaf1 a mode.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib.mgmt_edit import edits_ok

from downstream import TRUNK, run
from mode_drivers import Configured
from mode_lab import (
    ESI,
    LO,
    MAX_ET,
    PEER,
    VLANS,
    announce,
    bgp_segment,
    closed,
    configure,
    end_of_rib,
    host_route,
    known_unicast_passes,
    lab,
    log_lines,
    member,
    members_are,
    no_segment,
    sessions,
    within,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

HOST = ("00:00:5e:00:55:01", "10.10.10.77", 10)
NEW_HOST = ("00:00:5e:00:55:02", "10.10.10.78", 10)
EVI_LIMIT = (
    "/frr-services:services/domain[name='dc']/evpn/multihoming/ead-es-route-evi-limit"
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    # with manual_eor the peer has the capability of Graceful Restart
    yield from lab(request, manual_eor=True)


@pytest.fixture(name="leaf1")
def fixture_leaf1(tgen):
    "leaf1 with the segment and the peer without a route."
    leaf1 = tgen.gears["leaf1"]
    if tgen.exabgp.running():
        tgen.exabgp.start()
    no_segment(tgen.gears["leaf2"])
    run(tgen.gears["sw"], "ip link set %s down" % TRUNK["leaf2"])
    configure(leaf1)
    within(60, sessions(tgen, "leaf1", PEER), "the session with the peer")
    announce(tgen)
    end_of_rib(tgen, "leaf1")
    within(20, members_are(tgen, "leaf1"), "leaf1 is alone")
    yield leaf1
    announce(tgen)


def beside(tgen, single_active, **more):
    "The peer is a member that says its mode, leaf1 has heard it."
    announce(tgen, member(single_active, **more))
    within(20, members_are(tgen, "leaf1", PEER), "the peer is a member")

    def said():
        vteps = bgp_segment(tgen.gears["leaf1"]).get("vteps", [])
        have = [v.get("singleActive") for v in vteps if v["vtep_ip"] == PEER]
        return None if have == [single_active] else have

    within(20, said, "the peer says its mode")


#
# the port
#


def test_all_active_beside_an_all_active_peer(tgen, leaf1):
    beside(tgen, False)
    within(20, known_unicast_passes(tgen, "leaf1"), "both say all-active")


def test_all_active_beside_a_single_active_peer(tgen, leaf1):
    """The peer's port can be the one that is open: the port of leaf1 lets no
    frame in and none out. The flag goes: it is open again."""
    beside(tgen, True)
    within(10, closed(tgen, "leaf1"), "the peer says single-active")
    beside(tgen, False)
    within(20, known_unicast_passes(tgen, "leaf1"), "the peer says all-active")


def test_the_peer_with_the_other_mode_goes(tgen, leaf1):
    "Alone again leaf1 serves the site."
    beside(tgen, True)
    within(10, closed(tgen, "leaf1"), "the peer says single-active")
    announce(tgen)
    within(20, known_unicast_passes(tgen, "leaf1"), "leaf1 is alone")


def test_a_peer_without_a_common_vlan(tgen, leaf1):
    "No frame goes between the two, so its mode does not matter to leaf1."
    announce(tgen, member(True, vnis=(99,)))
    within(
        20,
        lambda: None
        if len(bgp_segment(leaf1).get("vteps", [])) == 1
        else "no ES route",
        "the ES route of the peer",
    )
    within(20, known_unicast_passes(tgen, "leaf1"), "nothing in common")


def test_the_other_mode_outlives_its_node(tgen, leaf1):
    """The node dies without a goodbye and has said it restarts gracefully: its
    routes stay for the restart time, and what they say with them. It returns
    with the mode of leaf1."""
    beside(tgen, True)
    tgen.exabgp.proc.kill()
    tgen.exabgp.proc.wait()

    def gone():
        return "still up" if sessions(tgen, "leaf1", PEER)() is None else None

    within(20, gone, "the session ends")
    assert members_are(tgen, "leaf1", PEER)() is None
    within(10, closed(tgen, "leaf1"), "the routes of the peer are still here")
    tgen.exabgp.start()
    within(60, sessions(tgen, "leaf1", PEER), "the peer is back")
    beside(tgen, False)
    end_of_rib(tgen, "leaf1")
    within(20, known_unicast_passes(tgen, "leaf1"), "both say all-active")


def test_a_segment_attached_beside_a_single_active_peer(tgen, leaf1):
    """The peer serves and leaf1 gets the segment anew, all-active. Its port is
    open until bgpd has said that the modes differ, no longer."""
    beside(tgen, True)
    no_segment(leaf1)
    within(20, known_unicast_passes(tgen, "leaf1"), "an ordinary port")
    configure(leaf1)
    within(10, closed(tgen, "leaf1"), "the modes differ")


def test_modes_differ_is_told(tgen, leaf1):
    """In the show and the list, with one line of the log when it begins and one
    when it is over. The same route again is no news."""
    driver = Configured(tgen)
    beside(tgen, False)
    driver.tells_mismatch("leaf1", False)
    before = driver.warnings("leaf1")
    beside(tgen, True)
    driver.tells_mismatch("leaf1", True)
    assert driver.warnings("leaf1") == before + 1
    announce(tgen, member(True), [host_route(*HOST)])
    within(10, lambda: remote(leaf1), "the host of the peer")
    announce(tgen, member(True, preference=2))
    within(20, members_are(tgen, "leaf1", PEER), "another preference")
    driver.tells_mismatch("leaf1", True)
    assert driver.warnings("leaf1") == before + 1
    beside(tgen, False)
    driver.tells_mismatch("leaf1", False)
    assert driver.warnings("leaf1") == before + 2


#
# the hosts of the peer
#


def mac_entry(leaf1, host=HOST):
    mac, _, vni = host
    out = leaf1.vtysh_cmd("show evpn mac vni %d mac %s json" % (vni, mac), isjson=True)
    return out.get(mac, out) if isinstance(out, dict) else {}


def remote(leaf1, host=HOST):
    "None when the host is behind the peer: in zebra and in the tenant."
    entry = mac_entry(leaf1, host)
    if entry.get("type") != "remote" or entry.get("forwardingVtep") != PEER:
        return "zebra has %s" % entry
    routes = leaf1.vtysh_cmd("show ip route vrf RED %s/32 json" % host[1], isjson=True)
    hops = [
        hop.get("ip")
        for paths in routes.values()
        for p in paths
        for hop in p["nexthops"]
    ]
    return None if hops == [PEER] else "RED has the host at %s" % hops


def test_host_of_an_all_active_peer_is_local(tgen, leaf1):
    "The peer's host is behind leaf1's own port too."
    beside(tgen, False)
    announce(tgen, member(False), [host_route(*HOST)])

    def local():
        entry = mac_entry(leaf1)
        return None if entry.get("type") == "local" else "zebra has %s" % entry

    within(20, local, "the host is a local one")


def test_host_of_a_single_active_peer_is_remote(tgen, leaf1):
    """It is not behind leaf1's port, which is closed. The host is a new one: one
    that was a local one before is held for the time of a peer that went."""
    beside(tgen, True)
    announce(tgen, member(True), [host_route(*NEW_HOST)])
    within(20, lambda: remote(leaf1, NEW_HOST), "the host is behind the peer")


#
# what leaf1 says
#


def said_by_leaf1(tgen):
    "The Single-Active bit in each A-D per ES route of leaf1, and their VNIs."
    flags, vnis = [], []
    for route in tgen.exabgp.rib(LO["leaf1"]).values():
        if route["type"] != 1 or route["etag"] != MAX_ET:
            continue
        ecs = wire.ext_communities(route["attrs"][16][1])
        # type 6, subtype 1, the flags (RFC 7432 7.5)
        flags += [ec[2] for ec in ecs if ec[:2] == bytes([6, 1])]
        vnis += [int.from_bytes(ec[4:], "big") for ec in ecs if ec[:2] == bytes([0, 2])]
    return flags, sorted(vnis)


@pytest.mark.parametrize("mode", (None, "all-active", "single-active"))
def test_flag_is_sent(tgen, leaf1, mode):
    """In each of the A-D per ES routes, two VNIs in one here. A changed mode
    sends them again without a withdrawal."""
    edits_ok(leaf1, [("merge", EVI_LIMIT, {"frr-services:ead-es-route-evi-limit": 2})])
    try:

        def says(bit):
            want = ([bit, bit], sorted(VLANS))
            have = said_by_leaf1(tgen)
            return None if have == want else "leaf1 says %s, VNIs %s" % have

        within(20, lambda: says(0), "two routes without a mode")
        mark = tgen.exabgp.mark(LO["leaf1"])
        if mode:
            configure(leaf1, mode=mode)
        bit = 1 if mode == "single-active" else 0
        within(10, lambda: says(bit), "two routes with the mode")
        gone = [
            route
            for update, _ in tgen.exabgp.updates(LO["leaf1"], mark)
            for route in update["withdraw"]
            if route["type"] == 1
        ]
        assert not gone, "withdrawn: %s" % gone
    finally:
        edits_ok(leaf1, [("remove", EVI_LIMIT, None)])


#
# leaf1 with a mode
#


def test_single_active_beside_an_all_active_peer(tgen, leaf1):
    "leaf1 closes, whatever the peer does. The peer says the same: leaf1 opens."
    beside(tgen, False)
    configure(leaf1, mode="single-active")
    within(10, closed(tgen, "leaf1"), "the peer says all-active")
    beside(tgen, True)
    within(20, known_unicast_passes(tgen, "leaf1"), "leaf1 has the higher preference")


def test_single_active_flap_closes(tgen, leaf1):
    "The port of leaf1 returns beside a peer that would win: it stays closed."
    configure(leaf1, mode="single-active")
    beside(tgen, True, preference=65535)
    within(10, closed(tgen, "leaf1"), "the peer has the higher preference")
    for state in ("down", "up"):
        run(tgen.gears["sw"], "ip link set %s %s" % (TRUNK["leaf1"], state))
    for _ in range(3):
        assert closed(tgen, "leaf1")() is None, "open after the flap"


def test_log_has_no_line_for_each_route(tgen, leaf1):
    "Twenty hosts and ten changes of the preference beside the other mode."
    beside(tgen, True)
    before = len(log_lines(leaf1, ESI, "single-active"))
    hosts = [
        host_route("00:00:5e:00:55:%02x" % n, "10.10.10.%d" % (100 + n), 10)
        for n in range(20)
    ]
    for number in range(10):
        announce(tgen, member(True, preference=10 + number), hosts[: 2 * number])
        within(20, members_are(tgen, "leaf1", PEER), "the member stays")
    assert len(log_lines(leaf1, ESI, "single-active")) == before
