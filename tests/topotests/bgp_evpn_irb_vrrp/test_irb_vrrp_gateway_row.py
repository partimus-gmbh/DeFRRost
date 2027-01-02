#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The bridge's row of a gateway set's MAC, wanted by two at once: by the set,
which wants the bridge's own entry while its node serves, and by the peer's
route, which wants a row on the VXLAN device.

- gw1 and gw2 both serve the external-vrrp set exc. gw2 gives it up, and
  gw1's route is at zebra before gw2's own entry goes: the bridge's row of
  the MAC changes its place at once, it is never deleted.
- An external-vrrp set on the SVI, which is a bridge without VLAN filtering
  and has the set's MAC as its own. The node stands by, then the set is
  removed, also while zebra is away, or becomes all-active: the bridge takes
  the frames for its own address again, a host's ping is answered.
- Two bridge domains on one bridge without VLAN filtering have a set each,
  both with the same MAC, and the node serves both. Filtering is switched on:
  the own entry of neither VLAN is deleted.
- The same two bridge domains, and a host in one of them. The node serves both
  or stands by for both, filtering is switched on and off, also while zebra is
  away.
  The bridge is no SVI any more, but every frame for the new SVIs passes it:
  no drop filter stays there, and a node that serves answers the host. A
  node that stands by is never without one of the two filters.
- Both gateways are master of the vrrp set, the IPv4 device of gw2 is
  protodown for another program's reason. gw2 announces nothing for its MAC:
  gw1's route of the MAC is in zebra's table, and the bridge's own entry
  stands.
"""

import json
import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen
from lib import topotest

from vrrp_common import (
    GATEWAYS,
    HOSTS,
    NODE_LO,
    ROOT,
    SVI,
    VNI,
    VRRP_DEV4,
    VRRP_MAC4,
    VRRP_MODE,
    SlowDataplane,
    check_delivery,
    check_master,
    check_remote_mac,
    check_role,
    check_set_state,
    check_vteps,
    delivery_handle,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    holds,
    ingress_filters,
    node_dataplane,
    services,
    set_leaf,
    start,
    type2,
    unique_ip,
    unique_mac,
    vip,
    vpls,
    vrrp_set,
    zebra_filter,
)
from irb_edge_common import VPLS, NetlinkWatch, add_macvlan, addr, bd

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
EXC_ID = 30
EXC_MAC = "00:00:5e:00:01:%02x" % EXC_ID
EXC_DEV = "exc%d" % VNI
EXC_IP = "10.0.%d.7" % VNI
EXC_SET = {
    "name": "exc",
    "redundancy-mode": "external-vrrp",
    "auto-mac-id": EXC_ID,
    "ipv4": [EXC_IP],
}
EXC_ANYCAST = VPLS.format(bd(VNI)) + "/irb/anycast[name='exc']"
# how long each message of zebra's to the kernel waits: long enough for the
# peer's route to come first. An operation goes behind the messages of those
# before it, and a step of the set behind the answer to the one before
HELD = 2.0

# the bridge without VLAN filtering on gw2, its bridge domains, and the MAC
# of their sets
PLAIN = "br250"
PLAIN_VNIS = (250, 251)
PLAIN_ID = 40
PLAIN_MAC = "00:00:5e:00:01:%02x" % PLAIN_ID
# a host in the first one, on the port of gw2 behind that of h2
PLAIN_HOST = {"h5": {"node": "gw2", "vni": PLAIN_VNIS[0], "ip": "10.0.250.25"}}
PLAIN_PORT = "gw2-eth2"

# a protodown reason of another program
OTHER_REASON = "1"
DROP_ADVERTS = "protocol ip pref 8 u32 match ip protocol 112 0xff action drop"
DROP_ADVERTS6 = "protocol ipv6 pref 9 u32 match ip6 protocol 112 0xff action drop"

NUD_PERMANENT = 0x80


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **PLAIN_HOST))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    # each test puts back what it changed: one that failed stops none after it
    return get_topogen()


def configure(tgen, gw, exc=False):
    sets = [vrrp_set({"priority": PRIORITY[gw]})]
    if exc:
        sets.append(EXC_SET)
    edit_ok(tgen.gears[gw], "merge", ROOT, gateway_services(gw, sets=sets))


def log_size(node):
    return os.path.getsize(os.path.join(node.gearlogdir, "zebra.log"))


def log_since(node, offset):
    with open(os.path.join(node.gearlogdir, "zebra.log"), "rb") as log:
        log.seek(offset)
        return log.read().decode(errors="replace")


def rows(node, mac, bridge="bridge"):
    """{VLAN (0: none): (device, local, sticky)} of bridge's rows of mac in
    node's kernel."""
    found = {}
    for row in json.loads(node.cmd_raises("bridge -j fdb show br %s" % bridge) or "[]"):
        # a device's own list of addresses is no row of the bridge
        if row.get("mac") != mac or row.get("master") != bridge:
            continue
        state = row.get("state", "")
        found[row.get("vlan") or 0] = (
            row.get("ifname"),
            "permanent" in (state if isinstance(state, list) else [state]),
            "sticky" in row.get("flags", []),
        )
    return found


def check_row(node, mac, want, vlan=VNI, bridge="bridge"):
    "The bridge's row of mac on vlan is want, None for no row."
    got = rows(node, mac, bridge).get(vlan)
    if got != want:
        return "%s: %s's row of %s on VLAN %d is %s, expected %s" % (
            node.name,
            bridge,
            mac,
            vlan,
            got,
            want,
        )
    return None


def row_events(watch, mac, vlans, bridge="bridge"):
    """The kernel's messages about bridge's rows of mac on vlans: [(time,
    new or del, VLAN, device index, local)]."""
    return [
        (ev[0], ev[2], ev[5], ev[3], bool(ev[9] & NUD_PERMANENT))
        for ev in watch.events
        if ev[1] == "fdb"
        and ev[7] == "bridge"
        and ev[8] == watch.ifindex[bridge]
        and ev[4] == mac
        and ev[5] in vlans
    ]


#
# tests
#


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    expect(check_vteps, _tgen(), count=60)


def test_config():
    "Both gateways take the set, gw1 is master of both families."
    tgen = _tgen()
    for gw in GATEWAYS:
        configure(tgen, gw)
    expect(check_master, tgen, "gw1", count=60)


def peer_route_seen(node, mac, peer, offset):
    "Whether bgpd gave zebra peer's route of mac, by zebra's log after offset."
    return bool(
        re.search(
            r"Recv MACIP ADD VNI %d MAC %s [^\n]*%s\b" % (VNI, mac, NODE_LO[peer]),
            log_since(node, offset),
            re.IGNORECASE,
        )
    )


def test_given_up_with_the_peers_route_here():
    """gw1 and gw2 both have exc's address and serve it. Each message zebra
    sends to gw2's kernel waits, then the outside program takes the address
    off gw2. gw2 withdraws its route, and gw1's is at zebra before zebra's
    drop filter is in the kernel, so before the own entry may go. The bridge
    never has no row of the MAC: gw1's row takes the place of the own entry,
    and the kernel tells no delete."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    for node in (gw1, gw2):
        add_macvlan(node, EXC_DEV, SVI, EXC_MAC, mode=VRRP_MODE)
        addr(node, EXC_DEV, EXC_IP + "/32")
    try:
        for node in (gw1, gw2):
            configure(tgen, node.name, exc=True)
            expect(check_delivery, node, EXC_MAC, True, count=30)

        def both_advertise():
            for origin in (gw1, gw2):
                if not any(k[0] == EXC_MAC for k in type2(gw2, origin, VNI) or {}):
                    return "gw2: no route of %s for %s" % (origin.name, EXC_MAC)
            return None

        expect(both_advertise, count=30)
        offset = log_size(gw2)
        watch = NetlinkWatch(gw2)
        slow = SlowDataplane(gw2, HELD)
        try:
            addr(gw2, EXC_DEV, EXC_IP + "/32", add=False)
            assert topotest.run_and_expect(
                lambda: peer_route_seen(gw2, EXC_MAC, "gw1", offset),
                True,
                count=300,
                wait=0.2,
            )[0], (
                "gw2: zebra has no route of gw1 for %s" % EXC_MAC
            )
            here = time.monotonic()
            expect(check_row, gw2, EXC_MAC, ("vxlan0", False, True), count=60)
        finally:
            slow.stop()
            watch.stop()
        filter_in = watch.first("filter", "new", SVI, delivery_handle(EXC_MAC))
        assert filter_in and here < filter_in, (
            "gw1's route was seen at %s, the filter at %s: the route was to come first"
            % (here, filter_in)
        )
        events = row_events(watch, EXC_MAC, (VNI,))
        assert not [
            e for e in events if e[1] == "del"
        ], "gw2: the bridge was without a row of %s: %s" % (EXC_MAC, events)
        expect(check_delivery, gw2, EXC_MAC, False, count=30)
    finally:
        for gw in GATEWAYS:
            edit_ok(tgen.gears[gw], "remove", EXC_ANYCAST)
            tgen.gears[gw].cmd("ip link del %s" % EXC_DEV)
    expect(check_master, tgen, "gw1", count=60)


#
# a bridge without VLAN filtering
#


def add_plain(node, mac, vnis):
    """The bridge PLAIN with mac, without VLAN filtering, in t10, with a VXLAN
    device for each VNI of vnis, whose PVID is the VNI."""
    node.cmd_raises("ip link add %s type bridge stp_state 0 vlan_filtering 0" % PLAIN)
    node.cmd_raises("ip link set %s type bridge mcast_snooping 0" % PLAIN)
    node.cmd_raises("ip link set %s address %s" % (PLAIN, mac))
    node.cmd_raises("ip link set %s addrgenmode none master t10" % PLAIN)
    for vni in vnis:
        dev = "vxlan%d" % vni
        node.cmd_raises(
            "ip link add %s type vxlan id %d dstport 4790 local %s nolearning"
            % (dev, vni, NODE_LO[node.name])
        )
        node.cmd_raises("ip link set %s master %s addrgenmode none" % (dev, PLAIN))
        node.cmd_raises("bridge vlan add vid %d dev %s pvid untagged" % (vni, dev))
        node.cmd_raises("bridge vlan add vid %d dev %s self" % (vni, PLAIN))
        node.cmd_raises("ip link set %s up" % dev)
    node.cmd_raises("ip link set %s up" % PLAIN)


def del_plain(node, vnis):
    for vni in vnis:
        edit_ok(node, "remove", VPLS.format(bd(vni)))
        node.cmd("ip link del vxlan%d" % vni)
    node.cmd("ip link del %s" % PLAIN)


def plain_set(vni):
    return {
        "name": "own",
        "redundancy-mode": "external-vrrp",
        "auto-mac-id": PLAIN_ID,
        "ipv4": [vip(vni)],
    }


def check_plain_filter(node, there):
    "zebra's drop filter for PLAIN_MAC is on PLAIN, or not."
    got = [f for f in ingress_filters(node, PLAIN) if f[3] == PLAIN_MAC]
    want = [zebra_filter(PLAIN_MAC)] if there else []
    if got != want:
        return "%s: filters %s on %s, expected %s" % (node.name, got, PLAIN, want)
    return None


def check_ping(host, ip):
    "ip answers host."
    out = host.cmd("ping -c 1 -W 1 %s" % ip)
    return None if " 0% packet loss" in out else "%s: %s" % (host.name, out)


@pytest.mark.parametrize("then", ["removed", "all-active", "removed without zebra"])
def test_bridge_address_after_the_set(then):
    """br250 on gw2 is the SVI of its bridge domain and has the set's MAC as
    its own address: the kernel made the own entry. The set is on br250, and
    gw2 stands by: the filter is in, the entry is out, a host's ping to an
    address of br250 is not answered. Then no gateway of a standby has the
    MAC any more, the set is removed or every node serves it: the filter goes
    and br250 answers the host, as before the set. The same when zebra is
    stopped on the standby, the set removed meanwhile, and zebra started: it
    has never seen the set."""
    tgen = _tgen()
    gw2, host = tgen.gears["gw2"], tgen.gears["h5"]
    vni = PLAIN_VNIS[0]
    ip = unique_ip("gw2", vni)
    add_plain(gw2, PLAIN_MAC, (vni,))
    try:
        gw2.cmd_raises("ip link set %s master %s" % (PLAIN_PORT, PLAIN))
        gw2.cmd_raises("ip link set %s up" % PLAIN_PORT)
        addr(gw2, PLAIN, ip + "/24")
        host.cmd_raises("ip neigh replace %s lladdr %s dev h5-eth0" % (ip, PLAIN_MAC))
        expect(check_ping, host, ip)
        expect(check_row, gw2, PLAIN_MAC, (PLAIN, True, False), 0, PLAIN)

        irb = {"unsolicited-neighbor-learning": "enable", "anycast": [plain_set(vni)]}
        edit_ok(gw2, "merge", ROOT, services(vpls(vni, irb)))
        expect(check_set_state, gw2, vni, "standby", "anycast", "own", count=30)
        expect(check_plain_filter, gw2, True)
        expect(check_row, gw2, PLAIN_MAC, None, 0, PLAIN)
        assert check_ping(host, ip) is not None, "a standby answered h5"

        the_set = VPLS.format(bd(vni)) + "/irb/anycast[name='own']"
        if then == "removed":
            edit_ok(gw2, "remove", the_set)
        elif then == "all-active":
            set_leaf(gw2, vni, "irb/anycast[name=own]/redundancy-mode", "all-active")
        else:
            kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
            try:
                edit_ok(gw2, "remove", the_set)
            finally:
                start_router_daemons(tgen, "gw2", ["zebra"])
            expect(check_vteps, tgen, count=60)
        expect(check_plain_filter, gw2, False)
        expect(check_ping, host, ip)
        expect(check_row, gw2, PLAIN_MAC, (PLAIN, True, False), 0, PLAIN)
    finally:
        host.cmd("ip neigh del %s dev h5-eth0" % ip)
        gw2.cmd("ip link set %s nomaster" % PLAIN_PORT)
        del_plain(gw2, (vni,))


PLAIN_SVIS = ["vlan%d" % vni for vni in PLAIN_VNIS]


def add_two(node, serves=True):
    """PLAIN without VLAN filtering, the SVI of two bridge domains whose sets
    have one MAC, and the SVIs that they have once PLAIN filters. A macvlan
    with PLAIN_MAC is on each SVI, with the addresses if the node serves."""
    add_plain(node, unique_mac(node.name, PLAIN_VNIS[0]), PLAIN_VNIS)
    for vni in PLAIN_VNIS:
        addr(node, PLAIN, unique_ip(node.name, vni) + "/24")
    add_macvlan(node, "gwplain", PLAIN, PLAIN_MAC)
    for vni, svi in zip(PLAIN_VNIS, PLAIN_SVIS):
        if serves:
            addr(node, "gwplain", vip(vni) + "/32")
        node.cmd_raises(
            "ip link add link %s name %s type vlan id %d" % (PLAIN, svi, vni)
        )
        node.cmd_raises("ip link set %s addrgenmode none master t10" % svi)
        node.cmd_raises("ip link set %s up" % svi)
        addr(node, svi, unique_ip(node.name, vni) + "/24")
        add_macvlan(node, "gw%d" % vni, svi, PLAIN_MAC)
        if serves:
            addr(node, "gw%d" % vni, vip(vni) + "/32")
    for vni in PLAIN_VNIS:
        irb = {
            "dataplane": {"linux": {"unique-on-interface": "svi"}},
            "unique": {"ipv4": {"address": [unique_ip(node.name, vni) + "/24"]}},
            "anycast": [plain_set(vni)],
        }
        edit_ok(node, "merge", ROOT, services(vpls(vni, irb)))


def del_two(node):
    for vni, svi in zip(PLAIN_VNIS, PLAIN_SVIS):
        node.cmd("ip link del gw%d" % vni)
        node.cmd("ip link del %s" % svi)
    node.cmd("ip link del gwplain")
    del_plain(node, PLAIN_VNIS)


def test_filtering_switched_on():
    """br250 on gw2 has no VLAN filtering and is the SVI of two bridge
    domains, whose sets have one MAC. gw2 serves both: the bridge has the own
    entry without a VLAN and, by the kernel, a copy in each VLAN. The SVIs of
    the two VLANs and the sets' devices on them are there. Filtering is
    switched on: each bridge domain has its own SVI now, and the own entry of
    neither VLAN is deleted for a moment."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    own = (PLAIN, True, False)
    try:
        add_two(gw2)
        for vlan in (0,) + PLAIN_VNIS:
            expect(check_row, gw2, PLAIN_MAC, own, vlan, PLAIN)
        expect(check_plain_filter, gw2, False)

        offset = log_size(gw2)
        watch = NetlinkWatch(gw2)
        try:
            gw2.cmd_raises("ip link set %s type bridge vlan_filtering 1" % PLAIN)

            def moved():
                log = log_since(gw2, offset)
                for vni in PLAIN_VNIS:
                    if not re.search(
                        r"vpls %s: delivery of %s on SVI \d+ bridge \d+ vlan %d "
                        % (bd(vni), PLAIN_MAC, vni),
                        log,
                    ):
                        return "gw2: %s is not on the SVI of its VLAN" % bd(vni)
                    r = check_row(gw2, PLAIN_MAC, own, vni, PLAIN)
                    if r:
                        return r
                return None

            expect(moved, count=30)
            holds(moved, seconds=8)
        finally:
            watch.stop()
        events = row_events(watch, PLAIN_MAC, PLAIN_VNIS, PLAIN)
        assert not [
            e for e in events if e[1] == "del"
        ], "gw2: own entries of %s were deleted: %s" % (PLAIN_MAC, events)
    finally:
        del_two(gw2)


def check_svi_filters(node, there):
    "zebra's drop filter for PLAIN_MAC is on the SVI of each VLAN, or on none."
    for svi in PLAIN_SVIS:
        got = [f for f in ingress_filters(node, svi) if f[3] == PLAIN_MAC]
        if got != ([zebra_filter(PLAIN_MAC)] if there else []):
            return "%s: filters %s on %s" % (node.name, got, svi)
    return None


def check_plain_announced(tgen, filtering):
    """The sets of both bridge domains are advertised, and gw1 has the routes. While
    PLAIN does not filter it is one VLAN, and two VNIs on it have none: neither set
    is advertised, and gw1 has no route."""
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    state = "advertised" if filtering else "evpn-not-ready"
    for vni in PLAIN_VNIS:
        r = check_set_state(gw2, vni, state, "anycast", "own")
        if r:
            return r
        there = (PLAIN_MAC, vip(vni)) in (type2(gw1, gw2, vni) or {})
        if there != filtering:
            return "gw1: a route of gw2 for %s %s: %s" % (PLAIN_MAC, vip(vni), there)
    return None


def plain_serves(node, filtering, serves):
    "The sets' addresses on their devices where PLAIN filters, or on that where not."
    for vni in PLAIN_VNIS:
        dev = "gw%d" % vni if filtering else "gwplain"
        addr(node, dev, vip(vni) + "/32", add=serves)


def check_plain_moved(node, offset, vnis_of):
    """The deliveries left the SVI of each bridge domain, by zebra's log since
    offset. vnis_of has the SVI and the VNIs that were bound to it."""
    log = log_since(node, offset)
    links = json.loads(node.cmd_raises("ip -j link show"))
    ifindex = {l["ifname"]: l["ifindex"] for l in links}
    for svi, vnis in vnis_of:
        for vni in vnis:
            left = "vpls %s: delivery of %s leaves SVI %d " % (
                bd(vni),
                PLAIN_MAC,
                ifindex[svi],
            )
            if left not in log:
                return "%s: %s has not left %s" % (node.name, bd(vni), svi)
    return None


def plain_moves(tgen, filtering, serves, without_zebra):
    """The place of the two sets on gw2 moves: br250 begins to filter by VLAN
    and each bridge domain gets its SVI above it, or br250 ends it and is the
    SVI of both. With without_zebra zebra is stopped while that happens. gw2
    serves: no filter goes in on br250, and h5 is answered. gw2 stands by: at
    each moment the filter of the old place or that of the new one is in, and
    br250 keeps none once it filters. Then gw2 takes over and answers."""
    gw2, host = tgen.gears["gw2"], tgen.gears["h5"]
    ip = vip(PLAIN_VNIS[0])
    handle = delivery_handle(PLAIN_MAC)
    # each SVI with the bridge domains that have it
    below, above = [(PLAIN, PLAIN_VNIS)], [
        (svi, (vni,)) for vni, svi in zip(PLAIN_VNIS, PLAIN_SVIS)
    ]
    old, new = (below, above) if filtering else (above, below)

    offset = log_size(gw2)
    watch = NetlinkWatch(gw2)
    try:
        if without_zebra:
            kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
        try:
            # the subnets are on one place at a time
            for svi, vnis in old:
                for vni in vnis:
                    addr(gw2, svi, unique_ip("gw2", vni) + "/24", add=False)
            for svi, vnis in new:
                for vni in vnis:
                    addr(gw2, svi, unique_ip("gw2", vni) + "/24")
            gw2.cmd_raises(
                "ip link set %s type bridge vlan_filtering %d" % (PLAIN, filtering)
            )
        finally:
            if without_zebra:
                start_router_daemons(tgen, "gw2", ["zebra"])
        if without_zebra:
            expect(check_vteps, tgen, count=60)

        if not serves:
            if filtering:
                expect(check_svi_filters, gw2, True)
            expect(check_plain_filter, gw2, not filtering)
            assert check_ping(host, ip) is not None, "a standby answered h5"
        else:
            expect(check_plain_moved, gw2, offset, old)
            expect(check_plain_announced, tgen, filtering, count=60)
            expect(check_ping, host, ip)
            holds(check_ping, host, ip, seconds=8)
    finally:
        watch.stop()

    if serves:
        assert watch.first("filter", "new", PLAIN, handle) is None, (
            "gw2: a filter went in on %s while gw2 serves" % PLAIN
        )
    else:
        for svi, _vnis in new:
            new_in = watch.first("filter", "new", svi, handle)
            for before, _vnis in old:
                old_out = watch.first("filter", "del", before, handle)
                assert new_in and (
                    old_out is None or new_in < old_out
                ), "gw2: the filter of %s came at %s, that of %s went at %s" % (
                    svi,
                    new_in,
                    before,
                    old_out,
                )
        plain_serves(gw2, filtering, True)
        expect(check_plain_announced, tgen, filtering, count=60)
        holds(check_ping, host, ip, seconds=8)
    assert check_plain_filter(gw2, False) is None
    if filtering:
        assert check_svi_filters(gw2, False) is None


@pytest.mark.parametrize("node_is", ["serving", "standby", "standby without zebra"])
def test_gateway_answers_after_filtering(node_is):
    """br250 on gw2 is the SVI of two bridge domains whose sets have one MAC,
    h5 is in the first VLAN. br250 begins to filter by VLAN, then it ends
    that again. gw2 serves both sets or stands by for both at each change,
    also with zebra stopped meanwhile. The VNIs of the two are up only while
    br250 filters, the hosts behind gw2 have their gateway all the time."""
    tgen = _tgen()
    gw2, host = tgen.gears["gw2"], tgen.gears["h5"]
    serves = node_is == "serving"
    without_zebra = node_is == "standby without zebra"
    ip = vip(PLAIN_VNIS[0])
    try:
        add_two(gw2, serves)
        for svi, vni in zip(PLAIN_SVIS, PLAIN_VNIS):
            addr(gw2, svi, unique_ip("gw2", vni) + "/24", add=False)
        gw2.cmd_raises("ip link set %s master %s" % (PLAIN_PORT, PLAIN))
        gw2.cmd_raises(
            "bridge vlan add vid %d dev %s pvid untagged" % (PLAIN_VNIS[0], PLAIN_PORT)
        )
        gw2.cmd_raises("ip link set %s up" % PLAIN_PORT)
        host.cmd_raises("ip neigh replace %s lladdr %s dev h5-eth0" % (ip, PLAIN_MAC))
        expect(check_plain_filter, gw2, not serves)
        if serves:
            expect(check_plain_announced, tgen, False, count=60)
            expect(check_ping, host, ip)
        else:
            assert check_ping(host, ip) is not None, "a standby answered h5"

        plain_moves(tgen, True, serves, without_zebra)
        if not serves:
            plain_serves(gw2, True, False)
            expect(check_svi_filters, gw2, True)
        plain_moves(tgen, False, serves, without_zebra)
    finally:
        host.cmd("ip neigh del %s dev h5-eth0" % ip)
        gw2.cmd("ip link set %s nomaster" % PLAIN_PORT)
        del_two(gw2)


def test_peers_route_while_the_device_is_down():
    """gw2 does not hear gw1's advertisements: both are master of the set.
    gw2's IPv4 device is protodown for another program's reason, so gw2 has
    the bridge's own entry and does not announce the MAC. gw1 does: its route
    is in gw2's zebra, remote toward gw1. The own entry stands all the same.
    The device released and the advertisements heard, gw1 is master alone."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    gw2.cmd_raises("ip link set %s protodown_reason %s on" % (VRRP_DEV4, OTHER_REASON))
    gw2.cmd_raises("tc qdisc add dev vxlan0 clsact")
    try:
        for f in (DROP_ADVERTS, DROP_ADVERTS6):
            gw2.cmd_raises("tc filter add dev vxlan0 ingress %s" % f)
        for node in (gw1, gw2):
            expect(check_role, node, "master", count=60)
        expect(check_delivery, gw2, VRRP_MAC4, True, count=30)
        expect(check_set_state, gw2, VNI, "device-down", "anycast", "gw", count=30)

        def only_gw1_announces():
            routes = {
                gw: any(
                    k[0] == VRRP_MAC4 for k in type2(gw2, tgen.gears[gw], VNI) or {}
                )
                for gw in GATEWAYS
            }
            if routes != {"gw1": True, "gw2": False}:
                return "routes of %s: %s" % (VRRP_MAC4, routes)
            return None

        expect(only_gw1_announces, count=30)
        expect(check_remote_mac, gw2, VRRP_MAC4, "gw1", count=30)
        holds(check_row, gw2, VRRP_MAC4, ("bridge", True, False), seconds=5)
    finally:
        gw2.cmd("tc qdisc del dev vxlan0 clsact")
        gw2.cmd(
            "ip link set %s protodown_reason %s off protodown off"
            % (VRRP_DEV4, OTHER_REASON)
        )
    expect(check_master, tgen, "gw1", count=60)


def test_memory_leaks():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
