#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The devices of a node and the bridge domain each is part of.

A peer's route is refused for the MAC of a device in the bridge domain of the
device: a VLAN device on the bridge and a macvlan on it in the bridge domain of
the VLAN, a port of the bridge in every one. A device that is in no bridge
domain refuses nothing. The answer follows a device that comes, goes or moves,
and the bridge domain that moves to another VLAN.

The devices are leaf2's. It has bridge domain 100 on layer 2 only.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413,W0611
from owned_macs_common import (
    BRIDGE_MAC,
    add_dummy,
    add_macvlan,
    add_svi,
    check_fdb_local,
    check_installed,
    check_link,
    check_out,
    check_ready,
    check_refused,
    check_refused_more,
    enter_bridge,
    expect,
    holds,
    inject,
    refusal_names,
    refused,
    reload_injector,
    route,
    running,
    setup_module,
    stop_injector,
    teardown_module,
    zebra_log,
)

SVI_MAC = "02:be:ef:00:02:64"
VRRP_MAC = "00:00:5e:00:01:0a"


def test_evpn_convergence():
    tgen = running()
    expect(check_ready, tgen)


def test_vrrp_mac_in_two_vlans():
    """leaf2 has a macvlan with a VRRP MAC on the SVI of bridge domain 100, a
    peer uses the same VRRP group in 100 and in 200. The peer's route of the
    MAC is refused in 100 and installed in 200."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    before = refused(leaf2, 100)
    try:
        add_svi(leaf2, 100, SVI_MAC)
        add_macvlan(leaf2, "gw100", "vlan100", VRRP_MAC)
        expect(check_link, leaf2, "gw100", VRRP_MAC)
        inject(tgen, [route(VRRP_MAC, vni=100), route(VRRP_MAC, vni=200)])
        expect(check_refused_more, leaf2, 100, before)
        assert check_out(leaf2, 100, VRRP_MAC) is None
        expect(check_installed, leaf2, 200, VRRP_MAC, static=True, count=10)
        assert check_out(leaf2, 100, VRRP_MAC) is None
    finally:
        stop_injector()
        leaf2.run("ip link del gw100")
        leaf2.run("ip link del vlan100")


def test_device_outside_the_bridge():
    """A dummy that is in no bridge gets the MAC of a peer's host: the host
    stays reachable, in zebra and in the kernel, and nothing is counted. The
    same for a route that comes when the dummy is there."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    first, second = "02:aa:00:00:01:01", "02:aa:00:00:01:02"
    before = refused(leaf2, 100)
    try:
        inject(tgen, [route(first, static=False)])
        expect(check_installed, leaf2, 100, first)
        add_dummy(leaf2, "devo1", first)
        holds(check_installed, leaf2, 100, first, seconds=3)
        add_dummy(leaf2, "devo2", second)
        reload_injector(tgen, [route(m, static=False) for m in (first, second)])
        expect(check_installed, leaf2, 100, second)
        assert refused(leaf2, 100) == before
    finally:
        stop_injector()
        leaf2.run("ip link del devo1")
        leaf2.run("ip link del devo2")


def test_port_enters_and_leaves():
    """A dummy with the MAC of a peer's host becomes a port of the bridge: the
    peer's route is refused in both bridge domains, and the bridge's local
    entries of the port stand. It leaves the bridge: both routes are back."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:01:03"
    try:
        add_dummy(leaf2, "devp1", mac)
        inject(tgen, [route(mac, vni=v, static=False) for v in (100, 200)])
        for vni in (100, 200):
            expect(check_installed, leaf2, vni, mac, count=10)
        before = {vni: refused(leaf2, vni) for vni in (100, 200)}
        port_in_and_out(leaf2, "devp1", mac, before)
    finally:
        stop_injector()
        leaf2.run("ip link del devp1")


def test_port_counts_in_every_vlan():
    """A port is in VLAN 100 alone and has the MAC of a peer's host of 100 and
    of one of 200. Both routes are refused: a port counts in each VLAN of its
    bridge, also where the kernel has no local entry for it."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:01:06"
    try:
        add_dummy(leaf2, "devv1", mac)
        enter_bridge(leaf2, "devv1", vids=(100,))
        expect(check_link, leaf2, "devv1", mac, "bridge")
        before = {vni: refused(leaf2, vni) for vni in (100, 200)}
        inject(tgen, [route(mac, vni=v, static=False) for v in (100, 200)])
        for vni in (100, 200):
            expect(check_refused_more, leaf2, vni, before[vni])
            holds(check_out, leaf2, vni, mac, seconds=2)
        expect(check_fdb_local, leaf2, mac, 100)
        assert check_fdb_local(leaf2, mac, 200) is not None
    finally:
        stop_injector()
        leaf2.run("ip link del devv1")


def test_lower_device_renamed():
    """The SVI below a macvlan gets another name, and nothing is said of the
    macvlan: its MAC stays this node's in the SVI's VLAN. The peer's route for
    it is refused as before, and so is the next one."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:01:07"
    before = refused(leaf2, 100)
    try:
        add_svi(leaf2, 100, SVI_MAC)
        add_macvlan(leaf2, "mv100", "vlan100", mac)
        expect(check_link, leaf2, "mv100", mac)
        inject(tgen, [route(mac, static=False)])
        expect(check_refused_more, leaf2, 100, before)
        leaf2.cmd_raises("ip link set vlan100 down")
        leaf2.cmd_raises("ip link set vlan100 name svi100")
        expect(check_link, leaf2, "svi100", SVI_MAC)
        holds(check_out, leaf2, 100, mac, seconds=3)
        before = refused(leaf2, 100)
        reload_injector(tgen, [route(mac, static=False, seq=1)])
        expect(check_refused_more, leaf2, 100, before)
        assert check_out(leaf2, 100, mac) is None
        leaf2.cmd_raises("ip link del mv100")
        expect(check_installed, leaf2, 100, mac)
    finally:
        stop_injector()
        leaf2.run("ip link del mv100")
        leaf2.run("ip link del svi100")
        leaf2.run("ip link del vlan100")


def test_show_lists_the_macs():
    """leaf2 has a port, an SVI in VLAN 100 and a macvlan on that. "show evpn
    vni" lists all three in bridge domain 100 and the port alone in 200, each
    with the interface that has it, and none of a dummy in no bridge."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    port, macvlan, outside = ("02:aa:00:00:01:%s" % n for n in ("08", "09", "0a"))
    every = {(BRIDGE_MAC["leaf2"], "bridge"), (port, "devs1")}
    want = {
        100: every | {(SVI_MAC, "vlan100"), (macvlan, "mvs1")},
        200: every,
    }

    def listed(vni):
        out = leaf2.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)
        have = {(e["mac"], e["interface"]) for e in out.get("ownedMacs", [])}
        # the devices of the topology have MACs of their own
        ours = {e for e in have if e[1] in ("bridge", "vlan100", "mvs1", "devs1")}
        if ours == want[vni] and "devs2" not in {e[1] for e in have}:
            return None
        return "leaf2 vni %d: %s, expected %s" % (vni, have, want[vni])

    try:
        add_svi(leaf2, 100, SVI_MAC)
        add_macvlan(leaf2, "mvs1", "vlan100", macvlan)
        add_dummy(leaf2, "devs1", port)
        enter_bridge(leaf2, "devs1", vids=(100,))
        add_dummy(leaf2, "devs2", outside)
        for vni in (100, 200):
            expect(listed, vni)
    finally:
        for dev in ("mvs1", "vlan100", "devs1", "devs2"):
            leaf2.run("ip link del %s" % dev)


def port_in_and_out(leaf, dev, mac, before):
    "dev, whose MAC peers have in both bridge domains, enters the bridge and leaves."
    enter_bridge(leaf, dev)
    expect(check_link, leaf, dev, mac, "bridge")
    for vni in (100, 200):
        expect(check_refused_more, leaf, vni, before[vni])
        expect(check_out, leaf, vni, mac)
        expect(check_fdb_local, leaf, mac, vni)
        holds(check_fdb_local, leaf, mac, vni, seconds=3)
    leaf.cmd_raises("ip link set %s nomaster" % dev)
    for vni in (100, 200):
        expect(check_installed, leaf, vni, mac)


def vni_vlan(leaf, vni, old, new):
    "The VNI vni moves from the VLAN old to the VLAN new, in the kernel and in zebra."
    leaf.cmd_raises("bridge vlan del vid %d dev vxlan0" % old)
    leaf.cmd_raises("bridge vlan add vid %d dev vxlan0" % new)
    leaf.cmd_raises("bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (new, vni))

    def there():
        out = leaf.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)
        if out.get("vlan") == new:
            return None
        return "%s vni %d: VLAN %s, expected %d" % (leaf.name, vni, out, new)

    expect(there)


def test_domain_moves_to_the_vlan():
    """The MAC of a peer's host is that of leaf2's SVI in VLAN 300, which no
    bridge domain has. Bridge domain 100 moves from VLAN 100 to 300: the route
    is refused from there on. It moves back: the route is installed again."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:01:04"
    try:
        leaf2.cmd_raises("bridge vlan add vid 300 dev bridge self")
        add_svi(leaf2, 300, mac)
        expect(check_link, leaf2, "vlan300", mac)
        inject(tgen, [route(mac, static=False)])
        expect(check_installed, leaf2, 100, mac, count=10)
        vni_vlan(leaf2, 100, 100, 300)
        # with the VLAN goes the instance, the new one counts from zero
        expect(check_refused, leaf2, 100, "device-mac", last={"mac": mac})
        expect(check_out, leaf2, 100, mac, vid=300)
        vni_vlan(leaf2, 100, 300, 100)
        expect(check_installed, leaf2, 100, mac)
    finally:
        stop_injector()
        leaf2.run("ip link del vlan300")
        leaf2.run("bridge vlan del vid 300 dev vxlan0")
        leaf2.run("bridge vlan del vid 300 dev bridge self")
        leaf2.run("bridge vlan add vid 100 dev vxlan0")
        leaf2.run("bridge vlan add vid 100 dev vxlan0 tunnel_info id 100")


def test_two_devices_one_mac():
    """Two ports of the bridge have the MAC of a peer's host. The one that came
    last goes: the route stays refused, and the next refusal names the port
    that is there."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:01:05"
    try:
        for dev in ("devt1", "devt2"):
            add_dummy(leaf2, dev, mac)
            enter_bridge(leaf2, dev, vids=(100,))
            expect(check_link, leaf2, dev, mac, "bridge")
        before = refused(leaf2, 100)
        inject(tgen, [route(mac, static=False)])
        expect(check_refused_more, leaf2, 100, before)
        leaf2.cmd_raises("ip link del devt2")

        def gone():
            out = leaf2.vtysh_cmd("show interface json", isjson=True)
            return "devt2 is still there" if "devt2" in out else None

        expect(gone)
        holds(check_out, leaf2, 100, mac, seconds=2)
        expect(check_fdb_local, leaf2, mac, 100)
        before, since = refused(leaf2, 100), len(zebra_log(leaf2))
        reload_injector(tgen, [route(mac, static=False, seq=1)])
        expect(check_refused_more, leaf2, 100, before)
        names = refusal_names(leaf2, since, mac)
        assert names and set(names) == {"devt1"}, names
    finally:
        stop_injector()
        leaf2.run("ip link del devt1")
        leaf2.run("ip link del devt2")
