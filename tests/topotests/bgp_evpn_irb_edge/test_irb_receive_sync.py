#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Routes of an Ethernet segment: sync routes, the default gateway policy
on them, and a synced address or MAC that a set takes.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    VMAC4,
    VMAC6,
    VPLS,
    bd,
    check_std,
    check_type2,
    edit_ok,
    expect,
    set_leaf,
    vip,
    zebra_neigh,
)
from lib.common_config import (
    kill_router_daemons,
    start_router_daemons,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    ESI,
    INJ_IP,
    _tgen,
    check_mac_is_gateway,
    check_neigh,
    check_peer,
    check_remote_mac,
    check_sync_mac,
    ensure_es,
    fdb_nhid,
    inject,
    port_has_mac,
    reload_injector,
    route,
    set_default_gateway_community,
    short_sync_hold,
    stop_injector,
    svi_macs,
    v6_set,
    v6_set_gone,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_es_route_survives_device_takeover():
    """A peer's MAC-only route on leaf1's ES 2 carries no VTEP, the ES is
    its nexthop: leaf2 installs it on vxlan0 through the ES's nexthop
    group (static, which every kernel takes with a nexthop group). A
    device on leaf2 takes the MAC and gives it back, and the restored
    entry points to the same nexthop group."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:59"
    inject(tgen, [dict(route(mac), esi=ESI[2])])

    def has_nhid():
        return None if fdb_nhid(leaf2, mac) else "no ES nexthop for %s" % mac

    expect(has_nhid)
    nhid = fdb_nhid(leaf2, mac)
    leaf2.cmd_raises("ip link add devv type dummy")
    leaf2.cmd_raises("ip link set devv address %s up" % mac)
    expect(check_remote_mac, leaf2, 100, mac, False)
    leaf2.cmd_raises("ip link del devv")
    expect(check_remote_mac, leaf2, 100, mac, True)

    def same_nhid():
        got = fdb_nhid(leaf2, mac)
        return None if got == nhid else "nexthop group %s, expected %s" % (got, nhid)

    expect(same_nhid)
    stop_injector()


def test_default_gateway_policy_reconciles_sync_routes():
    """A peer's route with only the default gateway community for a MAC
    on leaf2's own ES 1 is a sync route: under ignore zebra keeps a sync
    entry for it, under as-static it is the peer's static entry, which is
    never synced. The policy changes both ways while the route stands."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    short_sync_hold(leaf2)
    mac = "02:aa:00:00:00:5a"
    inject(tgen, [dict(route(mac, static=False, default_gateway=True), esi=ESI[1])])
    try:
        expect(check_sync_mac, leaf2, 100, mac, True)
        set_default_gateway_community(leaf2, "as-static", vni=100)
        expect(check_sync_mac, leaf2, 100, mac, False)
        set_default_gateway_community(leaf2, "ignore", vni=100)
        expect(check_sync_mac, leaf2, 100, mac, True)
    finally:
        set_default_gateway_community(leaf2, None, vni=100)
        stop_injector()


def test_synced_address_becomes_gateway():
    """A peer's sync route on leaf2's ES 1 binds an address to a host MAC:
    zebra has a local inactive neighbor the peer backs, programs vlan100
    with the host's MAC and leaf2 advertises the address as a proxy. Then
    the anycast set takes the address: the neighbor is the set's, with none
    of the peer's state, vlan100 no longer resolves the address to the
    host, and leaf2 advertises the address with the set's MAC only, not as
    a proxy."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2, spine = tgen.gears["leaf2"], tgen.gears["spine"]
    short_sync_hold(leaf2)
    host, ip = "02:aa:00:00:00:63", "10.0.100.82"
    inject(tgen, [dict(route(host, ip, static=False), esi=ESI[1])])

    def synced():
        n = zebra_neigh(leaf2, 100, ip) or {}
        if n.get("type") != "local" or n.get("mac") != host or not n.get("peerActive"):
            return "leaf2 vni 100 %s: %s, expected a sync entry" % (ip, n)
        return None

    def taken():
        n = zebra_neigh(leaf2, 100, ip) or {}
        if n.get("type") != "local" or n.get("mac") != VMAC4:
            return "leaf2 vni 100 %s: %s, expected the set's" % (ip, n)
        kept = [k for k in ("localInactive", "peerActive", "peerProxy") if n.get(k)]
        if kept:
            return "leaf2 vni 100 %s kept the peer's state %s: %s" % (ip, kept, n)
        return None

    try:
        expect(synced)
        expect(
            lambda: None
            if svi_macs(leaf2, "vlan100", ip) == [host]
            else "no sync entry"
        )
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(host, ip)],
            static=False,
            must=("ND:Proxy",),
            only_macs=[host],
        )
        leaf2.cmd_raises("ip addr add %s/32 dev gw100" % ip)
        set_leaf(leaf2, 100, "irb/anycast[name=gw]/ipv4", [vip(100), ip])
        expect(taken)
        expect(
            lambda: None
            if host not in svi_macs(leaf2, "vlan100", ip)
            else "vlan100 still resolves %s to %s" % (ip, host)
        )
        expect(check_type2, spine, leaf2, 100, absent=[(host, ip)], only_macs=[host])
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(VMAC4, ip)],
            must_not=("ND:Proxy",),
            only_macs=[VMAC4],
        )
    finally:
        stop_injector()
        edit_ok(
            leaf2,
            "delete",
            VPLS.format(bd(100)) + "/irb/anycast[name='gw']/ipv4[.='%s']" % ip,
        )
        leaf2.run("ip addr del %s/32 dev gw100" % ip)


def test_synced_mac_becomes_gateway_mac():
    """Peer sync routes on leaf2's ES 1 for the IPv6 anycast MAC, MAC-only
    and with a host address, before leaf2 has an IPv6 set: zebra has a
    local inactive MAC and neighbor the peer backs, the MAC on the ES's
    port, and leaf2 advertises the host address as a proxy. Then an IPv6
    anycast set takes the MAC: the MAC is the set's, with none of the
    peer's state, the port no longer has it, and the host address is gone
    from zebra, the SVI and leaf2's routes. Without the set the kept sync
    routes are leaf2's again."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2, spine = tgen.gears["leaf2"], tgen.gears["spine"]
    short_sync_hold(leaf2)
    addr, host = "2001:db8:100::1:1", "10.0.100.83"
    inject(
        tgen,
        [
            dict(route(VMAC6, static=False), esi=ESI[1]),
            dict(route(VMAC6, host, static=False), esi=ESI[1]),
        ],
    )

    def host_synced():
        n = zebra_neigh(leaf2, 100, host) or {}
        if n.get("type") != "local" or n.get("mac") != VMAC6 or not n.get("peerActive"):
            return "leaf2 vni 100 %s: %s, expected a sync entry" % (host, n)
        return None

    try:
        expect(check_sync_mac, leaf2, 100, VMAC6, True)
        expect(host_synced)
        expect(
            lambda: None if port_has_mac(leaf2, "esbond", VMAC6) else "no sync entry"
        )
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(VMAC6, host)],
            static=False,
            only_macs=[VMAC6],
        )
        v6_set(leaf2, addr)
        expect(check_mac_is_gateway, leaf2, VMAC6)
        expect(
            lambda: "esbond still has %s" % VMAC6
            if port_has_mac(leaf2, "esbond", VMAC6)
            else None
        )
        expect(check_neigh, leaf2, 100, host, None)
        expect(
            lambda: None
            if VMAC6 not in svi_macs(leaf2, "vlan100", host)
            else "vlan100 still resolves %s to %s" % (host, VMAC6)
        )
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(VMAC6, addr)],
            exact=True,
            only_macs=[VMAC6],
        )
        v6_set_gone(leaf2)
        expect(check_sync_mac, leaf2, 100, VMAC6, True)
        expect(host_synced)
    finally:
        stop_injector()
        v6_set_gone(leaf2)
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)


def test_peer_list_follows_held_addresses_across_zebra_restart():
    """leaf2's anycast set has a second address, a peer claims it with
    another MAC. gw100 loses the address: the set no longer holds it and
    the claim is no longer reported. Back on gw100 it is again, and when
    gw100 loses it while zebra is down, the restarted zebra and bgpd agree
    that it is no longer held."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other, vip2 = "02:aa:00:00:00:5b", "10.0.100.3"
    gw = VPLS.format(bd(100)) + "/irb/anycast[name='gw']"
    leaf2.cmd_raises("ip addr add %s/32 dev gw100" % vip2)
    set_leaf(leaf2, 100, "irb/anycast[name=gw]/ipv4", [vip(100), vip2])
    inject(tgen, [route(VMAC4, vip(100)), route(VMAC4, vip2), route(other, vip2)])
    try:
        expect(check_peer, leaf2, 100, INJ_IP, other_macs=[other])
        leaf2.cmd_raises("ip addr del %s/32 dev gw100" % vip2)
        expect(check_peer, leaf2, 100, INJ_IP)
        leaf2.cmd_raises("ip addr add %s/32 dev gw100" % vip2)
        expect(check_peer, leaf2, 100, INJ_IP, other_macs=[other])

        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        leaf2.cmd_raises("ip addr del %s/32 dev gw100" % vip2)
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_std, tgen, "leaf2", only_irb=True, count=90)
        expect(check_peer, leaf2, 100, INJ_IP, count=60)
    finally:
        stop_injector()
        edit_ok(leaf2, "delete", gw + "/ipv4[.='%s']" % vip2)
        leaf2.run("ip addr del %s/32 dev gw100" % vip2)


def test_sync_route_turns_static_in_place():
    """The peer's route for a MAC on leaf2's ES 1 changes, policy fixed: a
    sync entry while dynamic, none once the peer makes it static, a sync
    entry again when dynamic. Under as-static the Default Gateway community
    does the same: added in place it ends the sync entry, removed it brings
    it back."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2 = tgen.gears["leaf2"]
    short_sync_hold(leaf2)
    mac = "02:aa:00:00:00:5d"

    def peer(**kw):
        return [dict(route(mac, **kw), esi=ESI[1])]

    inject(tgen, peer(static=False))
    try:
        expect(check_sync_mac, leaf2, 100, mac, True)
        reload_injector(tgen, peer(static=True))
        expect(check_sync_mac, leaf2, 100, mac, False)
        reload_injector(tgen, peer(static=False))
        expect(check_sync_mac, leaf2, 100, mac, True)

        set_default_gateway_community(leaf2, "as-static", vni=100)
        reload_injector(tgen, peer(static=False, default_gateway=True))
        expect(check_sync_mac, leaf2, 100, mac, False)
        reload_injector(tgen, peer(static=False))
        expect(check_sync_mac, leaf2, 100, mac, True)
    finally:
        set_default_gateway_community(leaf2, None, vni=100)
        stop_injector()
