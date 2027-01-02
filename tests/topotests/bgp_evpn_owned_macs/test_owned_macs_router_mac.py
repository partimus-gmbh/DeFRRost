#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A peer's router MAC that is the MAC of a port of the bridge.

The kernel gives the port a local entry for its MAC. zebra may not take it
away for the row of the peer's router MAC, whatever comes first: the port, or
the route. bgpd keeps a route out of a VRF once its router MAC is a device's,
so zebra has both only until bgpd heard of the device. The last case stops
bgpd to stay there.

leaf2's VRF t10 is an EVPN VRF with the L3VNI 4000 in VLAN 4000.
"""

import json
import os
import signal
import sys
from contextlib import contextmanager

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413,W0611
from lib.topolog import logger

from irb_receive_common import check_vrf_route, l3vni, route5
from owned_macs_common import (
    BRIDGE_MAC,
    add_dummy,
    check_fdb_remote,
    check_link,
    check_ready,
    enter_bridge,
    expect,
    fdb_rows,
    holds,
    inject,
    running,
    setup_module,
    stop_injector,
    teardown_module,
)

PREFIX = "192.0.2.0/24"
VID = 4000


def port_entry(leaf, dev, mac, vid=VID):
    "The kernel has one entry of mac: the local one of dev, a port or the bridge."
    out = json.loads(leaf.cmd_raises("bridge -j fdb show br bridge") or "[]")
    rows = [e for e in out if e.get("mac") == mac and e.get("vlan") == vid]
    if len(rows) == 1:
        row = rows[0]
        if row.get("ifname") == dev and row.get("state") == "permanent":
            return None
    return "%s: entries of %s vlan %d: %s, expected %s's own" % (
        leaf.name,
        mac,
        vid,
        rows,
        dev,
    )


def router_mac_row(leaf, mac):
    "The peer's router MAC is on the VXLAN device, dynamic or static."
    return check_fdb_remote(leaf, mac, VID, True) and check_fdb_remote(
        leaf, mac, VID, False
    )


@contextmanager
def bgpd_stopped(leaf):
    "bgpd says nothing meanwhile: zebra keeps the routes it has."
    bgpd = leaf.claim_locked_pidfile("/var/run/frr/bgpd.pid")
    assert bgpd is not None, "bgpd does not run on %s" % leaf.name
    assert bgpd.signal(signal.SIGSTOP), "bgpd on %s exited" % leaf.name
    try:
        yield
    finally:
        assert bgpd.signal(signal.SIGCONT), "bgpd on %s exited" % leaf.name


def test_evpn_convergence():
    tgen = running()
    expect(check_ready, tgen)
    l3vni(tgen.gears["leaf2"], VID)


def test_router_mac_of_a_port():
    """The port is there first: the route stays out of the VRF, the port keeps
    its entry. The port goes: the router MAC gets its row."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:02:01"
    try:
        add_dummy(leaf2, "devr1", mac)
        enter_bridge(leaf2, "devr1", vids=(VID,))
        expect(check_link, leaf2, "devr1", mac, "bridge")
        inject(tgen, [route5(PREFIX, mac)])
        holds(port_entry, leaf2, "devr1", mac, seconds=5)
        assert check_vrf_route(leaf2, PREFIX, present=False) is None
        leaf2.cmd_raises("ip link del devr1")
        expect(check_vrf_route, leaf2, PREFIX)
        expect(router_mac_row, leaf2, mac)
    finally:
        stop_injector()
        leaf2.run("ip link del devr1")


def test_router_mac_becomes_a_port_mac():
    """The router MAC has its row, then a port of the bridge takes the MAC: the
    port gets its entry and keeps it."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:02:02"
    try:
        add_dummy(leaf2, "devr2", "02:aa:00:00:02:12")
        enter_bridge(leaf2, "devr2", vids=(VID,))
        inject(tgen, [route5(PREFIX, mac)])
        expect(router_mac_row, leaf2, mac)
        leaf2.cmd_raises("ip link set devr2 address %s" % mac)
        expect(check_link, leaf2, "devr2", mac, "bridge")
        expect(check_vrf_route, leaf2, PREFIX, present=False)
        holds(port_entry, leaf2, "devr2", mac, seconds=5)
    finally:
        stop_injector()
        leaf2.run("ip link del devr2")


def test_router_mac_is_a_port_mac():
    """As before, and bgpd says nothing: zebra has the router MAC and the port
    has the same MAC. The port's entry stands through what zebra does for the
    row. The port gives the MAC up: the row is back."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac, own = "02:aa:00:00:02:03", "02:aa:00:00:02:13"
    try:
        add_dummy(leaf2, "devr3", own)
        enter_bridge(leaf2, "devr3", vids=(VID,))
        inject(tgen, [route5(PREFIX, mac)])
        expect(router_mac_row, leaf2, mac)
        with bgpd_stopped(leaf2):
            leaf2.cmd_raises("ip link set devr3 address %s" % mac)
            expect(check_link, leaf2, "devr3", mac, "bridge")
            holds(port_entry, leaf2, "devr3", mac, seconds=5)
            logger.info("both have the MAC: %s", fdb_rows(leaf2, mac))
            leaf2.cmd_raises("ip link set devr3 address %s" % own)
            expect(router_mac_row, leaf2, mac)
    finally:
        stop_injector()
        leaf2.run("ip link del devr3")


def test_router_mac_of_the_bridge_and_a_port():
    """The bridge has the MAC first, so the one entry the kernel keeps is the
    bridge's, then a port has it too. The bridge gets another MAC: the entry is
    the port's from there on, and zebra leaves it at each step."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac, own = "02:aa:00:00:02:04", "02:aa:00:00:02:14"
    try:
        add_dummy(leaf2, "devr4", own)
        enter_bridge(leaf2, "devr4", vids=(VID,))
        inject(tgen, [route5(PREFIX, mac)])
        expect(router_mac_row, leaf2, mac)
        with bgpd_stopped(leaf2):
            leaf2.cmd_raises("ip link set bridge address %s" % mac)
            expect(check_link, leaf2, "bridge", mac)
            holds(port_entry, leaf2, "bridge", mac, seconds=3)
            leaf2.cmd_raises("ip link set devr4 address %s" % mac)
            expect(check_link, leaf2, "devr4", mac, "bridge")
            holds(port_entry, leaf2, "bridge", mac, seconds=3)
            leaf2.cmd_raises("ip link set bridge address %s" % BRIDGE_MAC["leaf2"])
            expect(check_link, leaf2, "bridge", BRIDGE_MAC["leaf2"])
            holds(port_entry, leaf2, "devr4", mac, seconds=5)
    finally:
        leaf2.run("ip link set bridge address %s" % BRIDGE_MAC["leaf2"])
        stop_injector()
        leaf2.run("ip link del devr4")
