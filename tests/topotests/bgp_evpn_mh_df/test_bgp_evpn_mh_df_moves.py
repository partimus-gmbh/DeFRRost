#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The tc filters of an all-active Ethernet segment while roles, ports, bridges and
VXLAN devices change (mh_df_common.py has the topology):

- The two leaves swap roles under traffic: the host misses or doubles frames for
  a moment only.
- Another preference of the DF is one message for the other leaf's zebra, which
  does not elect itself in between.
- The segment's port flaps, moves to a bridge without a VXLAN device, is renamed,
  and is deleted and made again.
- The VXLAN device is made again, and moves to a bridge without a segment.
- A bridge whose clear is kept out gets no marker: no mark reaches the routing.
- The last segment leaves a bridge while a VXLAN device comes: nothing stays.
- The segment of a port in use becomes another one.
- With two VXLAN devices that take the VNI from the packet both have markers. A
  clear on one of them goes at once.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.evpn import evpn_df_preference, evpn_df_preferences
from lib.evpn_segment import segment_path
from lib.mgmt_edit import edit_ok
from lib.topogen import get_topogen
from lib.topolog import logger

from mh_df_common import (
    ES_IF,
    Stream,
    access_port,
    add_segment_bond,
    add_vxlan,
    evpn_zebra_es,
    ready,
    restore_prefs,
    running,
    set_pref,
    start,
    stop,
)
from mh_df_filters import (
    CLEARS,
    ENFORCED,
    ES_LEAVES,
    ESI,
    MARKER,
    NEW,
    NON_DF_DROP,
    OF_DF,
    OF_LONE_DF,
    OF_NON_DF,
    SOON,
    es_filter,
    filters,
    filters_are,
    settled,
    state,
    state_is,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, ES_LEAVES)


def teardown_module(_mod):
    stop(get_topogen())


def _whole():
    "The topology, with each leaf's filters in force."
    tgen = running(ES_LEAVES)
    settled(tgen)
    for name in ES_LEAVES:
        state_is(tgen.gears[name], ENFORCED)
    return tgen


def _logged(leaf, text):
    return int(leaf.cmd("grep -c -- '%s' %s/zebra.log" % (text, leaf.gearlogdir)))


def test_another_preference_is_no_message_to_zebra():
    """leaf1 is the DF with its old preference and with the new one. leaf2 replaces
    the ES route it has of it: its zebra is told nothing of leaf1, and leaf2 is not
    the DF for a moment."""
    tgen = _whole()
    leaf1, leaf2 = (tgen.gears[n] for n in ES_LEAVES)
    told = "remote es %s vtep .* flags" % ESI
    elected = "df-change es %s" % ESI

    def _preference_of_leaf1():
        return list(evpn_df_preferences(leaf2, ESI).values())

    try:
        higher = evpn_df_preference(leaf1, ESI) + 1
        before = _logged(leaf2, told), _logged(leaf2, elected)
        set_pref(tgen, "leaf1", higher)
        topotest.expect_within(
            _preference_of_leaf1, [higher], 15, "leaf2: the preference of leaf1"
        )
        after = _logged(leaf2, told), _logged(leaf2, elected)
    finally:
        restore_prefs(tgen, ES_LEAVES)
    assert after == before


NO_VXLAN = ("none", "no VXLAN device in bridge")


def test_roles_swap_under_traffic():
    """leaf2 takes the role and gives it back, twice. What the host misses or has
    twice is the time between the two leaves' changes."""
    tgen = _whole()
    leaf1, leaf2 = (tgen.gears[n] for n in ES_LEAVES)
    stream = Stream(tgen, ES_LEAVES)
    try:
        for _ in range(2):
            set_pref(tgen, "leaf2", 60000)
            ready(tgen, ES_LEAVES, df="leaf2")
            filters_are(leaf2, OF_DF)
            filters_are(leaf1, OF_NON_DF)
            restore_prefs(tgen, ES_LEAVES)
            settled(tgen)
    finally:
        stream.stop()
        restore_prefs(tgen, ES_LEAVES)
    assert stream.through("leaf1") and stream.through("leaf2"), "a leaf never sent"
    lost, doubled = stream.lost_and_doubled()
    assert lost < 2 and doubled < 2, "in four swaps: %.2f s lost, %.2f s doubled" % (
        lost,
        doubled,
    )


def test_a_port_that_flaps():
    "The drop is there whenever the port comes up."
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    for _ in range(5):
        leaf.cmd_raises("ip link set %s down" % ES_IF)
        leaf.cmd_raises("ip link set %s up" % ES_IF)
        assert NON_DF_DROP in filters(leaf, [ES_IF])
    settled(tgen)
    state_is(leaf, ENFORCED)


def _other_bridge(leaf):
    leaf.cmd_raises("ip link add other type bridge vlan_filtering 1")
    leaf.cmd_raises("ip link set other up")


def test_a_port_in_a_bridge_without_vxlan():
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    _other_bridge(leaf)
    try:
        leaf.cmd_raises("ip link set %s master other" % ES_IF)
        state_is(leaf, ("none", "no VXLAN device in other"))
        filters_are(leaf, [], devs=["bridge", "vxlan0", "other", ES_IF])
    finally:
        access_port(leaf, ES_IF, 100)
        leaf.cmd_raises("ip link del other")
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_a_port_renamed_while_down():
    "With the other name it has no segment, and with its own again it has."
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    leaf.cmd_raises("ip link set %s down" % ES_IF)
    leaf.cmd_raises("ip link set %s name renamed" % ES_IF)
    try:
        filters_are(leaf, [], devs=["bridge", "vxlan0", "renamed"])
    finally:
        leaf.cmd_raises("ip link set renamed name %s" % ES_IF)
        leaf.cmd_raises("ip link set %s up" % ES_IF)
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_a_port_made_again():
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    leaf.cmd_raises("ip link del %s" % ES_IF)
    filters_are(leaf, [], devs=["bridge", "vxlan0"])
    add_segment_bond(leaf)
    filters_are(leaf, OF_NON_DF, limit=NEW)
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_a_vxlan_device_made_again():
    "The drops go with the last VXLAN device, and are back with the next."
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    leaf.cmd_raises("ip link del vxlan0")
    try:
        state_is(leaf, NO_VXLAN)
        filters_are(leaf, [], devs=["bridge", ES_IF])
    finally:
        add_vxlan(leaf)
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_a_vxlan_device_in_a_bridge_without_a_segment():
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    _other_bridge(leaf)
    try:
        leaf.cmd_raises("ip link set vxlan0 master other")
        state_is(leaf, NO_VXLAN)
        filters_are(leaf, [], devs=["bridge", "vxlan0", "other", ES_IF])
    finally:
        leaf.cmd_raises("ip link del vxlan0")
        add_vxlan(leaf)
        leaf.cmd_raises("ip link del other")
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_a_bridge_whose_clear_is_kept_out():
    """Somebody holds the place of the clear at the bridge's ingress when the port
    comes. The markers wait for the clear, and the state names it."""
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    leaf.cmd_raises("ip link set %s nomaster" % ES_IF)
    filters_are(leaf, [])
    at = "dev bridge ingress chain 0 pref 22"
    leaf.cmd_raises("tc filter add %s protocol ip flower action continue" % at)
    try:
        access_port(leaf, ES_IF, 100)

        def _said():
            now, why = state(leaf)
            text = "the mark is not cleared on bridge: Invalid argument"
            return now, text in (why or "")

        topotest.expect_within(_said, ("not enforced", True), SOON, "leaf2: the state")
        there = filters(leaf)
        assert MARKER not in there and CLEARS[1] in there, there
        assert es_filter(leaf)["markersWithoutClear"] == []
    finally:
        leaf.cmd_raises("tc filter del %s" % at)
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_the_filter_for_flooded_frames_out_of_the_bridge():
    """What zebra says of it is there where the port needs it, and nowhere else: a zebra
    that starts anew says the same."""
    tgen = _whole()
    leaf = tgen.gears["leaf2"]

    def _shown():
        return (
            "unknownUnicastFilter" in evpn_zebra_es(leaf, ESI),
            "Unknown unicast" in leaf.vtysh_cmd("show evpn es"),
        )

    topotest.expect_within(_shown, (True, True), SOON, "leaf2: in the bridge")
    leaf.cmd_raises("ip link set %s nomaster" % ES_IF)
    try:
        topotest.expect_within(_shown, (False, False), SOON, "leaf2: out of the bridge")
    finally:
        access_port(leaf, ES_IF, 100)
    settled(tgen)
    topotest.expect_within(_shown, (True, True), SOON, "leaf2: in the bridge again")


def _add_second(leaf):
    "Another VXLAN device that takes the VNI from the packet, on a port of its own."
    leaf.cmd_raises(
        "ip link add vxlan1 type vxlan dstport 4790 local 10.0.0.2 nolearning external"
    )
    leaf.cmd_raises("ip link set vxlan1 addrgenmode none up")


def test_the_last_segment_leaves_while_a_device_comes():
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    _add_second(leaf)
    try:
        leaf.cmd_raises(
            "ip link set %s nomaster && ip link set vxlan1 master bridge" % ES_IF
        )
        filters_are(leaf, [], devs=["bridge", "vxlan0", "vxlan1", ES_IF])
        state_is(leaf, ("none", "not bridged"))
    finally:
        leaf.cmd_raises("ip link del vxlan1")
        access_port(leaf, ES_IF, 100)
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_two_vxlan_devices_and_a_clear_on_one():
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    second = [("vxlan1",) + f[1:] for f in OF_NON_DF if f[0] == "vxlan0"]
    want = sorted(OF_NON_DF + second)
    devs = ["bridge", "vxlan0", "vxlan1", ES_IF]
    _add_second(leaf)
    try:
        leaf.cmd_raises("ip link set vxlan1 master bridge")
        filters_are(leaf, want, devs=devs)
        state_is(leaf, ENFORCED)
        # it would take the mark of this device's frames away again
        leaf.cmd_raises(
            "tc filter add dev vxlan1 ingress chain 0 protocol all pref 22"
            " handle 0x60040001 flower action skbedit mark 0/0xff000000 continue"
        )
        logger.info("leaf2, with the clear: %s", filters(leaf, devs))
        filters_are(leaf, want, limit=3, devs=devs)
    finally:
        leaf.cmd_raises("ip link del vxlan1")
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_the_segment_of_a_port_becomes_another():
    "leaf2 is alone in the new segment: the DF, without a node to filter."
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    change = {"name": ES_IF, "esi": "03:44:38:39:ff:ff:01:00:00:02"}
    path = segment_path(ES_IF)
    edit_ok(leaf, "merge", path, {"frr-services:ethernet-segment": [change]})
    try:
        filters_are(leaf, OF_LONE_DF)
        found = evpn_zebra_es(leaf, "03:44:38:39:ff:ff:01:00:00:02")["bumFilter"]
        assert (found["state"], found["splitHorizonVteps"]) == ("enforced", [])
    finally:
        change["esi"] = "03:44:38:39:ff:ff:01:00:00:01"
        edit_ok(leaf, "merge", path, {"frr-services:ethernet-segment": [change]})
    settled(tgen)
    state_is(leaf, ENFORCED)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
