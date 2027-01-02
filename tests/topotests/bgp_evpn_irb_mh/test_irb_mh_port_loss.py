#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf loses its port of the Ethernet segment, see irb_mh_common.py for the
topology. The leaf has hm's MAC as a static entry on that port, because the
other leaf advertises hm too, and the kernel keeps a static entry on a port
without carrier. zebra moves it to the nexthop group of the segment's other
leaf by itself, no setting asks for it, and back when the port returns.

What counts is the traffic of the hosts behind the leaf that lost the port:
h1 and h3 are routed to hm by their leaf, h2 is bridged to it, each in IPv4
and IPv6. Both ways to lose the port are taken: the bond's member goes down,
which takes hm's carrier with it, and the bond itself goes down.

A leaf without the port sees no frame of the segment's hosts. It claims
none of them as active there, so a host that goes silent leaves EVPN while
the port is down, and one that lives on behind the other leaf stays. These
tests use hosts of a MAC address alone, whose frames hm sends. The same goes
for the addresses of a host that the leaf has as active neighbors.

The VXLAN device has a row of its own for a MAC on the network, beside the
bridge's. It goes with the bridge's, when the port returns and when the
segment is removed from the leaf meanwhile.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_edge_common import BRIDGE_AGEING, access_port, holds
from irb_mh_common import (
    ES_IF,
    HM_IP,
    HM_IP6,
    HM_MAC,
    HM_MEMBER,
    HOSTS,
    LEAF_MEMBER,
    LEAVES,
    case_config,
    case_config_loads,
    case_convergence,
    check_claimed,
    check_es,
    check_es_both,
    check_host_route,
    check_zebra_host,
    config,
    es_config,
    expect,
    expect_answer,
    hm_announce,
    host_paths,
    leaf_ping,
    mode1_dataplane,
    peer_of,
    ping,
    segment_mode,
    set_active,
    start,
    stop,
    zebra_mac,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# Seconds after which the bridges call a silent MAC inactive, and for which a
# leaf keeps a MAC its peer no longer sees, in the tests of silent hosts.
AGEING = 10
HOLD = 20

# argv: device, source MAC. Three broadcast frames of a local EtherType.
SEND = (
    "import socket, sys; "
    "s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); "
    "s.bind((sys.argv[1], 0)); "
    "mac = bytes.fromhex(sys.argv[2].replace(':', '')); "
    "[s.send(bytes([255] * 6) + mac + bytes([0x88, 0xB5]) + bytes(50))"
    " for _ in range(3)]"
)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode1_dataplane)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def hm_ports(leaf):
    "The bridge ports of leaf's entries for hm's MAC, with each one's state."
    out = json.loads(leaf.cmd_raises("bridge -j fdb show br bridge"))
    return {
        e["ifname"]: e.get("state", "")
        for e in out
        if e["mac"] == HM_MAC and e.get("master") and e.get("vlan") == 100
    }


def check_hm_port(leaf, port, state=None):
    "leaf's bridge has hm's MAC on port alone, in state when given."
    got = hm_ports(leaf)
    if list(got) != [port] or (state is not None and got[port] != state):
        return "%s: hm's MAC on %s, expected %s %s" % (leaf.name, got, port, state)
    return None


def check_device_row(leaf, mac, present):
    "leaf's VXLAN device has a row of its own for mac, to a nexthop group, or none."
    out = json.loads(leaf.cmd_raises("bridge -j fdb show dev vxlan0"))
    rows = [e for e in out if e["mac"] == mac and not e.get("master")]
    if len(rows) != int(present) or any(not e.get("nhid") for e in rows):
        return "%s: the device's rows of %s are %s, expected %s" % (
            leaf.name,
            mac,
            rows,
            "one to a group" if present else "none",
        )
    return None


def hosts_reach_hm(tgen, leaf):
    "Every single-homed host of leaf reaches hm, IPv4 and IPv6."
    for name, host in sorted(HOSTS.items()):
        if host["leaf"] != leaf:
            continue
        for dst in (HM_IP, HM_IP6):
            expect(ping, tgen.gears[name], dst)


def test_the_configuration_loads():
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    case_config_loads(_tgen())


def test_evpn_convergence():
    "VTEPs, sessions and the ES on both leaves, leaf1 is the DF."
    case_convergence(_tgen())


def test_config():
    "Mode 1 on both leaves."
    case_config(_tgen(), 1, 2)


@pytest.mark.parametrize("leaf", LEAVES)
@pytest.mark.parametrize("lost", ["member", "bond"])
def test_port_loss(leaf, lost):
    """leaf loses its segment port while hm sends towards it. Its hosts reach
    hm over the other leaf, and over the port again when it is back."""
    tgen = _tgen()
    node = tgen.gears[leaf]
    port = LEAF_MEMBER[leaf] if lost == "member" else ES_IF

    set_active(tgen, leaf)
    hm_announce(tgen)
    hosts_reach_hm(tgen, leaf)
    expect(check_hm_port, node, ES_IF, "static")

    node.cmd_raises("ip link set %s down" % port)
    try:
        expect(check_es, node, up=False)
        set_active(tgen, peer_of(leaf))
        hosts_reach_hm(tgen, leaf)
        expect(check_hm_port, node, "vxlan0")
        expect(check_device_row, node, HM_MAC, True)
    finally:
        node.cmd_raises("ip link set %s up" % port)

    expect(check_es_both, tgen, count=60)
    expect(check_hm_port, node, ES_IF)
    expect(check_device_row, node, HM_MAC, False)
    set_active(tgen, leaf)
    hm_announce(tgen)
    hosts_reach_hm(tgen, leaf)


@pytest.mark.parametrize("leaf", LEAVES)
def test_port_out_of_the_bridge(leaf):
    """leaf's bond leaves the bridge and keeps its link, so the leaf is still a
    member of the segment for the others. Its hosts reach hm over the other
    leaf, and over the port again when it is back in the bridge."""
    tgen = _tgen()
    node = tgen.gears[leaf]
    set_active(tgen, leaf)
    hm_announce(tgen)
    hosts_reach_hm(tgen, leaf)
    expect(check_hm_port, node, ES_IF, "static")

    node.cmd_raises("ip link set %s nomaster" % ES_IF)
    try:
        set_active(tgen, peer_of(leaf))
        hosts_reach_hm(tgen, leaf)
        expect(check_es, node)
        expect(check_hm_port, node, "vxlan0")
        expect(check_device_row, node, HM_MAC, True)
    finally:
        access_port(node, ES_IF, 100)

    expect(check_es_both, tgen, count=60)
    expect(check_hm_port, node, ES_IF)
    expect(check_device_row, node, HM_MAC, False)
    set_active(tgen, leaf)
    hm_announce(tgen)
    hosts_reach_hm(tgen, leaf)


def test_addresses_are_not_claimed():
    """hm goes silent as leaf1 loses its port, with its addresses as active
    neighbors in leaf1's kernel: leaf1 no longer advertises them as active,
    and does again when hm answers on the port that is back."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    ips = (HM_IP, HM_IP6)

    def seen(ip):
        "Traffic has leaf1's kernel ask hm, whose answer makes the neighbor active."
        return ping(tgen.gears["h1"], ip) or check_zebra_host(
            leaf1, 100, ip, active=True
        )

    # longer than the test: the neighbors do not turn stale by themselves
    topotest.neigh_reachable_time(leaf1, ms=600000, devs=["vlan100"])
    set_active(tgen, "leaf1")
    hm_announce(tgen)
    for ip in ips:
        expect(seen, ip)
        expect(check_claimed, tgen, "leaf1", ip, True)

    leaf1.cmd_raises("ip link set %s down" % ES_IF)
    try:
        expect(check_es, leaf1, up=False)
        for ip in ips:
            expect(check_claimed, tgen, "leaf1", ip, False)
    finally:
        topotest.neigh_reachable_time(leaf1, devs=["vlan100"])
        leaf1.cmd_raises("ip link set %s up" % ES_IF)

    expect(check_es_both, tgen, count=60)
    hm_announce(tgen)
    for ip in ips:
        expect(seen, ip)
        expect(check_claimed, tgen, "leaf1", ip, True)


@pytest.fixture(name="ageing", scope="module")
def fixture_ageing():
    "Silent hosts age within seconds on both leaves."
    tgen = _tgen()
    leaves = [tgen.gears[leaf] for leaf in LEAVES]
    for leaf in leaves:
        config(leaf, "configure terminal\nevpn mh mac-holdtime %d\n" % HOLD)
        leaf.cmd_raises(
            "ip link set bridge type bridge ageing_time %d" % (AGEING * 100)
        )
    yield
    for leaf in leaves:
        config(leaf, "configure terminal\nno evpn mh mac-holdtime %d\n" % HOLD)
        leaf.cmd_raises("ip link set bridge type bridge ageing_time %d" % BRIDGE_AGEING)


def speak(tgen, leaf, mac):
    "The host mac sends on hm's member towards leaf."
    tgen.gears["hm"].cmd_raises(
        '%s -c "%s" %s %s' % (sys.executable, SEND, HM_MEMBER[leaf], mac)
    )


def check_seen(leaf, mac, active):
    "leaf has mac as local, active there or known from its peer only."
    m = zebra_mac(leaf, 100, mac)
    if not m or m.get("type") != "local" or bool(m.get("localInactive")) == active:
        return "%s: %s is %s, expected local, active %s" % (leaf.name, mac, m, active)
    return None


def check_advertised(tgen, mac, leaves, present=True):
    "Each of leaves advertises mac, or none does without present."
    for leaf in leaves:
        got = host_paths(tgen, leaf, 100, mac, None)
        if (got is not None) != present:
            return "%s: route of %s is %s, expected %s" % (leaf, mac, got, present)
    return None


def host_at_leaf1(tgen, mac):
    "mac speaks towards leaf1 alone: active there, leaf2 has it from leaf1."
    speak(tgen, "leaf1", mac)
    expect(check_seen, tgen.gears["leaf1"], mac, True)
    expect(check_seen, tgen.gears["leaf2"], mac, False)
    expect(check_advertised, tgen, mac, LEAVES)


def ports(tgen, leaves, state):
    for leaf in leaves:
        tgen.gears[leaf].cmd_raises("ip link set %s %s" % (ES_IF, state))


@pytest.mark.parametrize("lost", [("leaf1",), LEAVES], ids=["one", "both"])
def test_silent_host_is_withdrawn(ageing, lost):
    """A host fails over to leaf2 when leaf1 loses its port, leaf2 loses its
    own too in the second case, and the host goes silent: both leaves
    withdraw it while the ports are down."""
    tgen = _tgen()
    mac = "02:00:00:aa:01:%02x" % len(lost)
    host_at_leaf1(tgen, mac)
    ports(tgen, ["leaf1"], "down")
    try:
        expect(check_es, tgen.gears["leaf1"], up=False)
        speak(tgen, "leaf2", mac)
        expect(check_seen, tgen.gears["leaf2"], mac, True)
        ports(tgen, lost[1:], "down")
        expect(
            check_advertised,
            tgen,
            mac,
            LEAVES,
            present=False,
            count=2 * AGEING + 2 * HOLD,
        )
    finally:
        ports(tgen, lost, "up")
    expect(check_es_both, tgen, count=60)


def test_segment_removed_without_its_port(ageing):
    """leaf1 lost its port, and leaf2 no longer sees a host that both leaves
    had seen. leaf1 still holds the host when its segment is removed: no row
    of the host is left on leaf1."""
    tgen = _tgen()
    mac = "02:00:00:aa:04:01"
    leaf1 = tgen.gears["leaf1"]
    host_at_leaf1(tgen, mac)
    speak(tgen, "leaf2", mac)
    expect(check_seen, tgen.gears["leaf2"], mac, True)
    ports(tgen, ["leaf1"], "down")
    try:
        expect(check_device_row, leaf1, mac, True)
        expect(check_advertised, tgen, mac, ["leaf2"], present=False, count=3 * AGEING)
        expect(check_device_row, leaf1, mac, True, count=1)
        es_config(leaf1, False)
        expect(check_device_row, leaf1, mac, False, count=5)
    finally:
        es_config(leaf1, True)
        ports(tgen, ["leaf1"], "up")
    expect(check_es_both, tgen, count=60)


def test_live_host_stays(ageing):
    """While leaf1 has no port, a host that goes on speaking towards leaf2
    stays advertised by leaf2, and hm stays in reach of leaf1's host, for
    longer than a silent host is kept."""
    tgen = _tgen()
    mac = "02:00:00:aa:02:01"
    h1 = tgen.gears["h1"]
    host_at_leaf1(tgen, mac)
    hm_announce(tgen)

    def alive():
        speak(tgen, "leaf2", mac)
        return (
            check_advertised(tgen, mac, ["leaf2"])
            or ping(h1, HM_IP)
            or ping(h1, HM_IP6)
        )

    ports(tgen, ["leaf1"], "down")
    try:
        expect(check_es, tgen.gears["leaf1"], up=False)
        set_active(tgen, "leaf2")
        expect(alive)
        holds(alive, seconds=2 * AGEING + 2 * HOLD)
    finally:
        ports(tgen, ["leaf1"], "up")
    expect(check_es_both, tgen, count=60)


def test_quiet_host_at_single_active():
    """At a single-active segment leaf1 serves the VLAN, and no other leaf can
    speak for hm. It keeps hm's addresses while hm sends frames without any ARP
    or ND, for longer than its neighbor entries stay fresh, and leaf2 says none
    of them."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]

    def kept():
        speak(tgen, "leaf1", HM_MAC)
        for ip in (HM_IP, HM_IP6):
            wrong = (
                check_host_route(tgen, "leaf1", 100, ip)
                or check_host_route(tgen, "leaf2", 100, ip, present=False)
                or check_zebra_host(leaf1, 100, ip, active=True)
            )
            if wrong:
                return wrong
        return None

    set_active(tgen, "leaf1")
    segment_mode(tgen, "single-active")
    try:
        hm_announce(tgen)
        for ip in (HM_IP, HM_IP6):
            expect_answer(leaf1, 100, ip)
        expect(kept)
        holds(kept, seconds=75)
    finally:
        segment_mode(tgen, "all-active")
    expect(check_es_both, tgen, count=60)


def test_host_that_answers_nobody():
    """leaf2 has hm by the word of leaf1 alone, as a remote host while the
    segment is single-active and leaf2 is closed, and as a peer's host once it
    is all-active again. It is asked by leaf2 and no answer comes there: hm
    answers no ARP first, and all it says goes to leaf1 later. leaf2 keeps its
    row, and nobody withdraws anything."""
    tgen = _tgen()
    leaf1, leaf2, hm = (tgen.gears[name] for name in ("leaf1", "leaf2", "hm"))

    def stays(kind, said_by):
        speak(tgen, "leaf1", HM_MAC)
        leaf_ping(leaf2, HM_IP)
        rows = json.loads(leaf2.cmd_raises("ip -j neigh show %s dev vlan100" % HM_IP))
        if [r.get("lladdr") for r in rows] != [HM_MAC]:
            return "leaf2: the kernel's row of %s is %s" % (HM_IP, rows)
        for leaf in LEAVES:
            wrong = check_host_route(tgen, leaf, 100, HM_IP, present=leaf in said_by)
            if wrong:
                return wrong
        return check_zebra_host(leaf2, 100, HM_IP, kind=kind)

    set_active(tgen, "leaf1")
    hm_announce(tgen)
    expect_answer(leaf1, 100, HM_IP)
    segment_mode(tgen, "single-active")
    try:
        expect(stays, "remote", ["leaf1"])
        hm.cmd_raises("sysctl -w net.ipv4.conf.all.arp_ignore=8")
        holds(stays, "remote", ["leaf1"], seconds=20)
        # with leaf2 open it is leaf1 that has to hear hm, or both let it go
        hm.cmd_raises("sysctl -w net.ipv4.conf.all.arp_ignore=0")
        segment_mode(tgen, "all-active")
        expect(stays, "local", LEAVES)
        expect(check_zebra_host, leaf2, 100, HM_IP, active=False)
        # a question and its end take 8 s
        holds(stays, "local", LEAVES, seconds=20)
    finally:
        hm.cmd_raises("sysctl -w net.ipv4.conf.all.arp_ignore=0")
        segment_mode(tgen, "all-active")
    expect(check_es_both, tgen, count=60)


def test_host_of_the_lost_port_alone(ageing):
    """leaf2 knows a host from leaf1 only when leaf1 loses its port. leaf1
    withdraws it, leaf2 keeps it for the hold time, and has it as active as
    soon as it speaks there."""
    tgen = _tgen()
    mac = "02:00:00:aa:03:01"
    leaf2 = tgen.gears["leaf2"]
    host_at_leaf1(tgen, mac)
    ports(tgen, ["leaf1"], "down")
    try:
        expect(check_advertised, tgen, mac, ["leaf1"], present=False, count=HOLD)

        def kept():
            return check_seen(leaf2, mac, False) or check_advertised(
                tgen, mac, ["leaf2"]
            )

        holds(kept, seconds=HOLD / 2)
        speak(tgen, "leaf2", mac)
        expect(check_seen, leaf2, mac, True, count=5)
        expect(check_advertised, tgen, mac, ["leaf2"])
    finally:
        ports(tgen, ["leaf1"], "up")
    expect(check_es_both, tgen, count=60)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
