#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
redundancy-mode external-vrrp between the two leaves: an external program (VRRP)
moves the anycast address between the leaves' macvlans, and only a leaf
whose macvlan has it advertises it. Moving the address moves the route,
also when the old holder's withdraw is held up (the race of the old
bgp_evpn_vrrp_gw/test_evpn_vrrp_gw_race.py, forced by dropping the old
holder's BGP traffic at the spine).

IPv6 the same way with its own set: a backup keeps the kernel's link-local
on its macvlan, but must not advertise it, or it would claim the shared
link-local next to the holder.

VNI 100 in mode 2 on both leaves, dual stack. Anycast sets gw (IPv4) and gw6
(IPv6, link-local auto) with redundancy-mode external-vrrp, on macvlans gw100
and gw100v6 (EUI-64 link-local). leaf1 starts as holder of 10.0.100.1 and
2001:db8:100::1.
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
from lib.topolog import logger

from irb_edge_common import (
    LEAF_LO,
    LEAVES,
    ROOT,
    VMAC4,
    VMAC6,
    VPLS,
    add_macvlan,
    addr,
    base_dataplane,
    bd,
    check_set_state,
    check_type2,
    check_vteps,
    edit_ok,
    eui64_ll,
    expect,
    irb_mode2,
    local_fdb,
    mode2_devices,
    services,
    set_leaf,
    start,
    type2,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    vip6,
    vni_rd,
    vpls,
    zebra_neigh,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

VNI = 100
GW = (VMAC4, vip(VNI))
GW6 = [(VMAC6, vip6(VNI)), (VMAC6, eui64_ll(VMAC6))]
OTHER_MAC = "02:aa:00:00:00:02"
EXTERNAL = {"redundancy-mode": "external-vrrp"}


def dataplane(leaf):
    base_dataplane(leaf, vnis=(VNI,))
    mode2_devices(leaf, VNI)
    addr(leaf, "vlan100", unique_ip6(leaf.name, VNI) + "/64")
    # the kernel's EUI-64 link-local, the same on both leaves: no DAD
    gw6 = add_macvlan(leaf, "gw100v6", "vlan100", VMAC6, up=False)
    leaf.cmd_raises("ip link set %s addrgenmode eui64" % gw6)
    leaf.cmd_raises("sysctl -w net.ipv6.conf.%s.accept_dad=0" % gw6)
    leaf.cmd_raises("ip link set %s up" % gw6)
    local_fdb(leaf, VMAC6, VNI)
    if leaf.name == "leaf1":
        addr(leaf, gw6, vip6(VNI) + "/128")
    else:
        addr(leaf, "gw100", vip(VNI) + "/32", add=False)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def uroutes(leaf):
    "The unique routes of leaf: IPv4, IPv6 and vlan100's link-local."
    mac = unique_mac(leaf, VNI)
    return [
        (mac, unique_ip(leaf, VNI)),
        (mac, unique_ip6(leaf, VNI)),
        (mac, eui64_ll(mac)),
    ]


def routes(leaf, v4, v6):
    "The routes leaf sends holding the IPv4 (v4) and the IPv6 (v6) set."
    return uroutes(leaf) + ([GW] if v4 else []) + (GW6 if v6 else [])


def check_holders(tgen, holders, holders6=("leaf1",)):
    """run_and_expect-compatible: exactly the leaves of holders send the
    IPv4 anycast route and those of holders6 the IPv6 anycast routes, the
    link-local included, besides their unique routes. A holder's set reads
    advertised, the backup's standby."""
    spine = tgen.gears["spine"]
    for name in LEAVES:
        leaf = tgen.gears[name]
        want = routes(name, name in holders, name in holders6)
        r = check_type2(spine, leaf, VNI, want, exact=True)
        if r:
            return r
        for set_name, h in (("gw", holders), ("gw6", holders6)):
            state = "advertised" if name in h else "standby"
            r = check_set_state(leaf, VNI, state, "anycast", set_name)
            if r:
                return r
    return None


def move(tgen, src, dst):
    "External VRRP moves the IPv4 address from src to dst."
    if src:
        addr(tgen.gears[src], "gw100", vip(VNI) + "/32", add=False)
    if dst:
        addr(tgen.gears[dst], "gw100", vip(VNI) + "/32")


def move6(tgen, src, dst):
    "External VRRP moves the IPv6 address from src to dst."
    if src:
        addr(tgen.gears[src], "gw100v6", vip6(VNI) + "/128", add=False)
    if dst:
        addr(tgen.gears[dst], "gw100v6", vip6(VNI) + "/128")


def block_bgp(node, peer_ip, block):
    """Drop, or stop dropping, the TCP traffic (BGP) node receives from
    peer_ip. The image has no iptables, so a tc ingress filter does it."""
    dev = "%s-eth0" % node.name
    if block:
        node.cmd_raises("tc qdisc replace dev %s clsact" % dev)
        node.cmd_raises(
            "tc filter add dev %s ingress protocol ip prio 1 u32"
            " match ip src %s/32 match ip protocol 6 0xff action drop" % (dev, peer_ip)
        )
    else:
        node.cmd_raises("tc filter del dev %s ingress prio 1" % dev)


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP."
    tgen = _tgen()
    expect(check_vteps, tgen, (VNI,), count=60)


def irb(leaf):
    "Mode 2, dual stack, both anycast sets with redundancy-mode external-vrrp."
    i = irb_mode2(leaf, VNI, **EXTERNAL)
    i["unique"]["ipv6"] = {"address": [unique_ip6(leaf, VNI) + "/64"]}
    i["anycast"].append(
        dict({"name": "gw6", "ipv6": {"address": [vip6(VNI)]}}, **EXTERNAL)
    )
    return i


def test_config():
    "Both leaves take the configuration with redundancy-mode external-vrrp."
    tgen = _tgen()
    for name in LEAVES:
        edit_ok(tgen.gears[name], "merge", ROOT, services(vpls(VNI, irb(name))))


def test_only_holder_advertises():
    """leaf1 holds both addresses and advertises them, leaf2 is standby
    and sends only its unique routes, also no route for the link-local
    gw100v6 keeps."""
    tgen = _tgen()
    expect(check_holders, tgen, ("leaf1",))


def test_ipv6_move_and_back():
    """Moving the IPv6 address moves its routes, the link-local with them:
    the old holder keeps the link-local on gw100v6 but stops advertising
    it. The IPv4 set stays on leaf1 meanwhile."""
    tgen = _tgen()
    move6(tgen, "leaf1", "leaf2")
    expect(check_holders, tgen, ("leaf1",), ("leaf2",))
    move6(tgen, "leaf2", None)
    expect(check_holders, tgen, ("leaf1",), ())
    move6(tgen, None, "leaf1")
    expect(check_holders, tgen, ("leaf1",))


def test_move_and_back():
    "Moving the address moves the route, in both directions."
    tgen = _tgen()
    move(tgen, "leaf1", "leaf2")
    expect(check_holders, tgen, ("leaf2",))
    move(tgen, "leaf2", "leaf1")
    expect(check_holders, tgen, ("leaf1",))


def test_overlap_and_none():
    """During a split brain both leaves hold and advertise the address.
    With no holder nobody advertises it."""
    tgen = _tgen()
    move(tgen, None, "leaf2")
    expect(check_holders, tgen, ("leaf1", "leaf2"))
    move(tgen, "leaf1", None)
    expect(check_holders, tgen, ("leaf2",))
    move(tgen, "leaf2", None)
    expect(check_holders, tgen, ())
    move(tgen, None, "leaf1")
    expect(check_holders, tgen, ("leaf1",))


def _failover_with_held_withdraw(tgen, old, new):
    """Hold old's BGP traffic at the spine across the move: the spine gets
    new's route while it still has old's. Once old's withdraw comes
    through, only new advertises the address, and new keeps it."""
    spine = tgen.gears["spine"]
    block_bgp(spine, LEAF_LO[old], True)
    try:
        move(tgen, old, new)
        # new's route arrives while old's stale route is still there,
        # short window, the spine's hold time for old is 10 s
        expect(
            check_type2,
            spine,
            tgen.gears[new],
            VNI,
            routes(new, True, new == "leaf1"),
            exact=True,
            count=8,
        )
        r = check_type2(
            spine, tgen.gears[old], VNI, routes(old, True, old == "leaf1"), exact=True
        )
        logger.info(
            "held withdraw of %s at the spine: %s", old, r or "stale route seen"
        )
        assert r is None, "the withdraw of %s was not held: %s" % (old, r)
    finally:
        block_bgp(spine, LEAF_LO[old], False)
    expect(check_holders, tgen, (new,))
    n = zebra_neigh(tgen.gears[new], VNI, vip(VNI))
    assert n and n.get("type") == "local" and n.get("mac") == VMAC4, n


def test_failover_delayed_withdraw():
    """leaf1 -> leaf2 with leaf1's withdraw held at the spine, then
    leaf2 -> leaf1 with leaf2's withdraw held."""
    tgen = _tgen()
    _failover_with_held_withdraw(tgen, "leaf1", "leaf2")
    _failover_with_held_withdraw(tgen, "leaf2", "leaf1")


def test_peer_static_route_same_ip_other_mac():
    """leaf2 serves the same anycast address with another MAC (its own
    configured MAC on its macvlan). Both static routes reach the spine. A
    peer's route for an address a local set owns leaves the local entry
    alone: each leaf keeps its own MAC bound to the address in zebra and
    keeps advertising it, and bgpd keeps the local route although the
    other leaf's static route may win best path. When leaf2 lets go,
    leaf1 is unaffected."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    set_leaf(leaf2, VNI, "irb/anycast[name=gw]/mac", OTHER_MAC)
    leaf2.cmd_raises("ip link set gw100 address %s" % OTHER_MAC)
    move(tgen, None, "leaf2")
    expect(check_type2, spine, leaf1, VNI, routes("leaf1", True, True), exact=True)
    expect(
        check_type2,
        spine,
        leaf2,
        VNI,
        uroutes("leaf2") + [(OTHER_MAC, vip(VNI))],
        exact=True,
    )

    def local_binding(leaf, mac):
        n = zebra_neigh(leaf, VNI, vip(VNI))
        if not n or n.get("type") != "local" or n.get("mac") != mac:
            return "%s %s: %s, expected local %s" % (leaf.name, vip(VNI), n, mac)
        return None

    expect(local_binding, leaf1, VMAC4)
    expect(local_binding, leaf2, OTHER_MAC)
    expect(check_set_state, leaf1, VNI, "advertised", "anycast")
    expect(check_set_state, leaf2, VNI, "advertised", "anycast")

    move(tgen, "leaf2", None)
    expect(check_type2, spine, leaf2, VNI, uroutes("leaf2"), exact=True)
    expect(check_type2, spine, leaf1, VNI, routes("leaf1", True, True), exact=True)
    expect(local_binding, leaf1, VMAC4)

    leaf2.cmd_raises("ip link set gw100 address %s" % VMAC4)
    edit_ok(leaf2, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']/mac")
    expect(check_holders, tgen, ("leaf1",))


def check_quiet(tgen, holders, rds, seen):
    """run_and_expect-compatible: check_holders(holders). Each look also
    records in seen an anycast route that a leaf outside holders sends
    under any of its RDs in rds ({leaf: [rd]}), so a moment of it on the
    way counts too."""
    spine = tgen.gears["spine"]
    for name, leaf_rds in rds.items():
        if name in holders:
            continue
        for rd in leaf_rds:
            routes = type2(spine, tgen.gears[name], VNI, rd) or {}
            bad = [k for k in routes if k == GW or k in GW6]
            if bad:
                seen.append((name, rd, bad))
    return check_holders(tgen, holders, holders)


def leaf_rds(tgen):
    return {name: [vni_rd(tgen.gears[name], VNI)] for name in LEAVES}


class SentWatch:
    """The MAC/IP routes a leaf's zebra hands its bgpd from now on, read
    from a log: zebra's (debug zebra vxlan in frr.conf) logs each one as
    "Send MACIP Add", bgpd's (debug bgp zebra) as "Recv MACIP Add". A
    route that is sent and withdrawn again between two looks at the spine
    shows here. A restarted daemon logs only after its configuration has
    turned its debugging on, so the watch reads the log of the daemon that
    keeps running."""

    PATTERN = {"zebra": "Send MACIP Add", "bgpd": "Recv MACIP Add"}

    def __init__(self, leaf, daemon="zebra"):
        self.leaf = leaf
        self.daemon = daemon
        self.start = len(self._lines())

    def _lines(self):
        cmd = "grep '%s' %s/%s.log || true" % (
            self.PATTERN[self.daemon],
            self.leaf.gearlogdir,
            self.daemon,
        )
        return self.leaf.run(cmd).splitlines()

    def sent(self, macs):
        "The lines since the start that hand bgpd a route of one of macs."
        return [
            line
            for line in self._lines()[self.start :]
            if any(" MAC %s " % mac in line for mac in macs)
        ]

    def check_resent(self):
        """run_and_expect-compatible: zebra has handed bgpd each unique
        route of the leaf since the start."""
        lines = self.sent([unique_mac(self.leaf.name, VNI)])
        missing = [
            (mac, ip)
            for mac, ip in uroutes(self.leaf.name)
            if not any(" MAC %s IP %s " % (mac, ip) in line for line in lines)
        ]
        if missing:
            return "%s's %s has no %s yet" % (self.leaf.name, self.daemon, missing)
        return None

    def check(self, resent):
        """When resent, wait until zebra has sent the unique routes again.
        Then no anycast route since the start (the log shows what zebra
        sends)."""
        if resent:
            expect(self.check_resent, count=60)
        sent = self.sent([VMAC4, VMAC6])
        assert not sent, "%s's %s logs anycast routes: %s" % (
            self.leaf.name,
            self.daemon,
            sent,
        )


def test_standby_reconfigured():
    """Every commit re-derives what leaf2, the standby, advertises:
    advertise routes mac, none and unset on the anycast sets, mac-ip
    advertise disable and enable on the bridge domain, protodown of its
    macvlans on and off. leaf2 stays standby and sends no anycast route,
    neither at a look at the spine nor in what its zebra hands bgpd, also
    not a MAC-only one: it has none of the addresses.
    leaf1 sends one MAC-only route per MAC with routes mac."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    rds = leaf_rds(tgen)
    seen = []
    watch = SentWatch(leaf2)
    expect(check_quiet, tgen, ("leaf1",), rds, seen)
    for name in ("gw", "gw6"):
        path = "irb/anycast[name=%s]/advertise/routes" % name
        set_leaf(leaf2, VNI, path, "mac")
        set_leaf(leaf1, VNI, path, "mac")
    want1 = uroutes("leaf1") + [(VMAC4, None), (VMAC6, None)]
    expect(check_type2, spine, leaf1, VNI, want1, exact=True)
    expect(check_type2, spine, leaf2, VNI, uroutes("leaf2"), exact=True)
    for name in ("gw", "gw6"):
        expect(check_set_state, leaf2, VNI, "standby", "anycast", name)
        set_leaf(leaf2, VNI, "irb/anycast[name=%s]/advertise/routes" % name, "none")
        expect(check_set_state, leaf2, VNI, "disabled", "anycast", name)
    expect(check_type2, spine, leaf2, VNI, uroutes("leaf2"), exact=True)
    for leaf in (leaf2, leaf1):
        for name in ("gw", "gw6"):
            edit_ok(
                leaf,
                "remove",
                VPLS.format(bd(VNI)) + "/irb/anycast[name='%s']/advertise" % name,
            )
    expect(check_quiet, tgen, ("leaf1",), rds, seen)

    adv = "domain[name=dc]/evpn/mac-ip/advertise"
    set_leaf(leaf2, VNI, adv, "disable")
    expect(check_type2, spine, leaf2, VNI, absent=uroutes("leaf2"))
    edit_ok(
        leaf2,
        "remove",
        VPLS.format(bd(VNI)) + "/domain[name='dc']/evpn/mac-ip/advertise",
    )
    expect(check_quiet, tgen, ("leaf1",), rds, seen)

    for dev in ("gw100", "gw100v6"):
        leaf2.cmd_raises("ip link set %s protodown on" % dev)
    for name in ("gw", "gw6"):
        expect(check_set_state, leaf2, VNI, "device-down", "anycast", name)
    for dev in ("gw100", "gw100v6"):
        leaf2.cmd_raises("ip link set %s protodown off" % dev)
    expect(check_quiet, tgen, ("leaf1",), rds, seen)
    assert not seen, "the standby sent anycast routes: %s" % seen
    watch.check(resent=True)


def restart_bgpd(tgen, name, holders):
    """Restart bgpd on name and wait until the spine has every route again
    (check_quiet with holders). The leaves outside holders must send no
    anycast route at any look, under the old or the new RD."""
    spine = tgen.gears["spine"]
    rds = leaf_rds(tgen)
    seen = []
    watch = SentWatch(tgen.gears["leaf2"])
    kill_router_daemons(tgen, name, ["bgpd"], save_config=False)
    expect(
        check_type2,
        spine,
        tgen.gears[name],
        VNI,
        absent=uroutes(name),
        rd=rds[name][0],
        count=30,
    )
    start_router_daemons(tgen, name, ["bgpd"])
    expect(check_quiet, tgen, holders, rds, seen, count=90)
    rds[name].append(vni_rd(tgen.gears[name], VNI))
    expect(check_quiet, tgen, holders, rds, seen)
    assert not seen, "a standby sent anycast routes: %s" % seen
    # leaf2 is the standby, its zebra replays only to its own new bgpd
    watch.check(resent=name == "leaf2")


def test_standby_bgpd_restart():
    """leaf2's bgpd restarts: zebra replays its routes to the new bgpd,
    the unique ones, never the anycast ones."""
    restart_bgpd(_tgen(), "leaf2", ("leaf1",))


def test_holder_bgpd_restart():
    """leaf1's bgpd restarts. The addresses stay where they are, so leaf2
    stays standby while leaf1's routes are gone, and leaf1 sends every
    route again when its bgpd is back."""
    restart_bgpd(_tgen(), "leaf1", ("leaf1",))


def test_standby_zebra_restart():
    """leaf2's zebra restarts: mgmtd replays the configuration and the new
    zebra finds the addresses on leaf1 only, so leaf2 is standby again
    and sends its unique routes, never the anycast ones. Last in the
    module, a failure stops the module."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    rds = leaf_rds(tgen)
    seen = []
    # the new zebra logs only once its configuration is read, bgpd keeps
    # running and logs what it gets
    watch = SentWatch(leaf2, "bgpd")
    kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf2", ["zebra"])
    for name in ("gw", "gw6"):
        expect(check_set_state, leaf2, VNI, "standby", "anycast", name, count=60)
    expect(check_quiet, tgen, ("leaf1",), rds, seen, count=60)
    assert not seen, "the standby sent anycast routes: %s" % seen
    watch.check(resent=True)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
