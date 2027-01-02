#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel rows of a gateway set's MAC, the bridge's row (bridge, VLAN,
MAC) and the VXLAN device's own row (vxlan0, VNI, MAC), while zebra's
requests for them are outstanding, overdue, refused or contradicted. gw1 at
priority 150 is master of the vrrp set gw, gw2 at 100 backup, vrrpd on both.
The external-vrrp set exc (auto-mac-id 30, macvlan exc100) is served by the
gateways that hold its address.

- gw2 takes exc while its request for the bridge's own entry of the MAC
  waits, and gw1 takes exc meanwhile: gw2 never installs gw1's route, and
  once the request is done gw2 serves with its own entry and no row on
  vxlan0. The same with the request held past zebra's deadline for an answer.
- gw2 takes exc and gives it back while its request for the bridge's own
  entry waits: in the end it has gw1's rows of the MAC again.
- gw2 takes exc and the kernel applies its removal of the drop filter
  while zebra's answer is overdue: gw2 is protected throughout, the
  bridge's row is local before each removal, and gw1's route stays out.
- gw2 takes exc while the kernel refuses its bridge entry: gw2 keeps gw1's
  rows of the MAC.
- VNI 100 moves to another VLAN on gw2: the rows of the set's MACs on the
  old VLAN go, vxlan0's own rows stay.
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
from lib.topogen import get_topogen
from lib import topotest

from vrrp_common import (
    GATEWAYS,
    HOSTS,
    NODE_LO,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VNI,
    VRRP_MAC4,
    VRRP_MAC6,
    VRRP_MODE,
    SlowDataplane,
    access_port,
    check_delivery,
    check_master,
    check_remote_mac,
    check_vteps,
    delivery_handle,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    node_dataplane,
    start,
    unique_mac,
    unprotected,
    vrrp_set,
)
from irb_edge_common import (
    VPLS,
    NetlinkWatch,
    add_macvlan,
    addr,
    bd,
    bridge_local,
    holds,
    local_fdb,
    type2,
    vni_map,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
MACS = (VRRP_MAC4, VRRP_MAC6)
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
# how long each held message of zebra's waits: below zebra's deadline for
# a kernel answer (10 s), and past it
HELD = 4.0
OVERDUE = 13.0
# the VLAN VNI 100 moves to
MOVED_VLAN = 300


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)
        access_port(node, "leaf3-eth2", ROUTED_VNI)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **ROUTED_HOST))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    # each test puts back what it changed: one that failed stops none after it
    return get_topogen()


def configure(tgen, gw, priority=None, exc=False):
    "The sets of gw: gw at priority (gw's own unless given), exc if asked."
    sets = [vrrp_set({"priority": priority or PRIORITY[gw]})]
    if exc:
        sets.append(EXC_SET)
    edit_ok(tgen.gears[gw], "merge", ROOT, gateway_services(gw, sets=sets))


def remove_exc(tgen):
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        edit_ok(node, "remove", EXC_ANYCAST)
        node.cmd("ip link del %s" % EXC_DEV)


#
# zebra's log
#


def log_size(node):
    return os.path.getsize(os.path.join(node.gearlogdir, "zebra.log"))


def log_since(node, offset):
    with open(os.path.join(node.gearlogdir, "zebra.log"), "rb") as log:
        log.seek(offset)
        return log.read().decode(errors="replace")


def entry_asked(node, mac, offset, word):
    """Whether zebra sent a request about the bridge's row of mac that puts
    (word "on") or takes away ("off") the bridge's own entry, after the first
    offset bytes of its log. None if not, for first_value()."""
    sent = r"bridge row of MAC %s VLAN \d+ on \d+: [^\n]*, gateway %s\b" % (mac, word)
    return True if re.search(sent, log_since(node, offset)) else None


def entry_overdue(node, mac, offset):
    """Whether zebra waited longer than its deadline for the kernel's answer
    about the bridge's own entry of mac: it says so once and goes on
    waiting."""
    late = r"no clear answer for \d+ s about the bridge's own entry for %s onto" % mac
    return bool(re.search(late, log_since(node, offset)))


def filter_requests(node, mac, offset):
    "The ids of zebra's removals of its drop filter of mac after offset."
    return [
        int(i)
        for i in re.findall(
            r"request (\d+): the drop filter for %s off" % mac,
            log_since(node, offset),
        )
    ]


def named_overdue(node, request, offset):
    "Whether zebra's log after offset names request as overdue."
    return bool(
        re.search(r"request %d\b[^\n]*overdue" % request, log_since(node, offset))
    )


def past_deadline(node, request, what, offset):
    """Whether zebra waited longer than its deadline for the kernel's answer
    to request, the request for what: it names the request overdue, or
    counts the request for what refused for a timeout."""
    if named_overdue(node, request, offset):
        return True
    timeout = r"the kernel refused %s[^\n]*\(Connection timed out\)" % re.escape(what)
    return bool(re.search(timeout, log_since(node, offset)))


def first_value(fn, count=60, wait=0.5):
    "The first value of fn() that is not None, polled."
    got = []

    def look():
        value = fn()
        if value is None:
            return "none yet from %s" % fn.__name__
        got.append(value)
        return None

    _, result = topotest.run_and_expect(look, None, count=count, wait=wait)
    assert result is None, result
    return got[0]


#
# the kernel's rows of a MAC
#


def fdb_rows(node, mac):
    """(bridge rows, device rows) of mac in node's kernel. A bridge row is
    {"port", "vlan", "local", "sticky", "static"}, a row of vxlan0's own
    {"dst", "vni", "sticky"}."""
    bridge, device = [], []
    for row in json.loads(node.cmd_raises("bridge -j fdb show") or "[]"):
        if row.get("mac") != mac:
            continue
        flags = row.get("flags", [])
        state = row.get("state", "")
        states = state if isinstance(state, list) else [state]
        if "master" in row:
            bridge.append(
                {
                    "port": row.get("ifname"),
                    "vlan": row.get("vlan", 0),
                    "local": "permanent" in states,
                    "sticky": "sticky" in flags,
                    "static": "static" in states,
                }
            )
        elif "self" in flags and row.get("ifname") == "vxlan0":
            device.append(
                {
                    "dst": row.get("dst", row.get("nhid")),
                    "vni": row.get("src_vni", row.get("vni")),
                    "sticky": "sticky" in flags,
                }
            )
    return bridge, device


def check_peer_rows(node, mac, peer, vlan=VNI):
    """node's kernel holds peer's route of mac: the bridge's row on vxlan0
    on vlan, not local, and vxlan0's own row of the VNI to peer's VTEP."""
    bridge, device = fdb_rows(node, mac)
    rows = [r for r in bridge if r["vlan"] == vlan]
    if len(rows) != 1 or rows[0]["port"] != "vxlan0" or rows[0]["local"]:
        return "%s %s: bridge rows on vlan %d %s, expected one on vxlan0" % (
            node.name,
            mac,
            vlan,
            rows,
        )
    to_peer = [r for r in device if r["vni"] == VNI and r["dst"] == NODE_LO[peer]]
    if len(device) != 1 or not to_peer:
        return "%s %s: vxlan0's rows %s, expected one to %s" % (
            node.name,
            mac,
            device,
            NODE_LO[peer],
        )
    return None


def check_own_rows(node, mac):
    """node serves mac: the bridge's own entry is its only row, and vxlan0
    has no row of mac."""
    bridge, device = fdb_rows(node, mac)
    rows = [r for r in bridge if r["vlan"] == VNI]
    if len(rows) != 1 or rows[0]["port"] != "bridge" or not rows[0]["local"]:
        return "%s %s: bridge rows %s, expected the bridge's own entry" % (
            node.name,
            mac,
            rows,
        )
    if device:
        return "%s %s: vxlan0's rows %s, expected none" % (node.name, mac, device)
    return None


def peer_rows_installed(watch, mac):
    """The times of the NEWs of the bridge's row of mac on vxlan0 without
    local state: a peer's route installed."""
    vx = watch.ifindex["vxlan0"]
    return [
        ev[0]
        for ev in watch.events
        if ev[1] == "fdb"
        and ev[2] == "new"
        and ev[3] == vx
        and watch.entry_in(ev, mac, VNI) is False
    ]


def check_advertised(tgen, node, mac):
    "The spine has node's route of mac in VNI 100."
    if not any(k[0] == mac for k in type2(tgen.gears["spine"], node, VNI) or {}):
        return "%s: the spine has no route of %s for %s" % (node.name, node.name, mac)
    return None


#
# tests
#


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both gateways take the set, gw1 is master of both families."
    tgen = _tgen()
    for gw in GATEWAYS:
        configure(tgen, gw)
    expect(check_master, tgen, "gw1", count=60)


@pytest.mark.parametrize("delay", [HELD, OVERDUE], ids=["held", "overdue"])
def test_peer_route_during_entry(delay):
    """gw2 has exc, gw1 not yet. Each message zebra's dataplane on gw2
    sends waits delay seconds. The outside program puts exc's address on
    gw2: zebra asks for the bridge's own entry of the MAC. While the
    request waits, gw1 takes exc and gw2 receives gw1's route of the MAC.
    gw2 never puts that route into its kernel. Once the request is done,
    gw2's bridge has its own entry, vxlan0 no row of the MAC, gw2 serves
    exc and the spine has gw2's route of the MAC. With delay past zebra's
    deadline the request is overdue, and the same holds: without a line of
    that in zebra's log the run is inconclusive."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    for node in (gw1, gw2):
        add_macvlan(node, EXC_DEV, SVI, EXC_MAC, mode=VRRP_MODE)
    offset = log_size(gw2)
    seen = {}
    try:
        configure(tgen, "gw2", exc=True)
        expect(check_delivery, gw2, EXC_MAC, False, count=30)
        watch = NetlinkWatch(gw2)
        slow = SlowDataplane(gw2, delay)
        try:
            addr(gw2, EXC_DEV, EXC_IP + "/32")

            first_value(lambda: entry_asked(gw2, EXC_MAC, offset, "on"), count=120)
            addr(gw1, EXC_DEV, EXC_IP + "/32")
            configure(tgen, "gw1", exc=True)

            def route_then_entry():
                route = any(k[0] == EXC_MAC for k in type2(gw2, gw1, VNI) or {})
                entry = bool(bridge_local(gw2, EXC_MAC, VNI))
                if route and not entry:
                    seen.setdefault("route", time.monotonic())
                if entry:
                    seen.setdefault("entry", time.monotonic())
                    return None
                return "gw2: no entry of %s yet" % EXC_MAC

            _, result = topotest.run_and_expect(
                route_then_entry, None, count=300, wait=0.2
            )
            assert result is None, result
        finally:
            slow.stop()
            watch.stop()
        if "route" not in seen:
            pytest.skip("inconclusive: gw1's route came after gw2's entry")
        if delay > HELD and not entry_overdue(gw2, EXC_MAC, offset):
            pytest.skip("inconclusive: the answer about the entry was never overdue")
        installed = peer_rows_installed(watch, EXC_MAC)
        assert not installed, "gw2: gw1's row of %s installed at %s: %s" % (
            EXC_MAC,
            installed,
            watch.events,
        )
        expect(check_own_rows, gw2, EXC_MAC, count=30)
        expect(check_delivery, gw2, EXC_MAC, True, count=30)
        expect(check_advertised, tgen, gw2, EXC_MAC, count=30)
    finally:
        remove_exc(tgen)
    expect(check_master, tgen, "gw1", count=60)


def local_before_removals(watch, mac):
    """The times of the DELs of zebra's filter of mac at which the bridge's
    row of mac was not local: [] if none."""
    svi, handle = watch.ifindex[SVI], delivery_handle(mac)
    entry, out = False, []
    for ev in watch.events:
        local = watch.entry_in(ev, mac, VNI)
        if local is not None:
            entry = local
        elif ev[1:5] == ["filter", "del", svi, handle] and not entry:
            out.append(ev[0])
    return out


def peer_rows_while_filter_in(watch, mac):
    """The times gw1's row of mac went into the kernel while zebra's filter
    of mac was in."""
    svi, handle = watch.ifindex[SVI], delivery_handle(mac)
    vx = watch.ifindex["vxlan0"]
    filt, out = True, []
    for ev in watch.events:
        if ev[1:5] in (["filter", "new", svi, handle], ["filter", "del", svi, handle]):
            filt = ev[2] == "new"
        elif (
            filt
            and ev[1:4] == ["fdb", "new", vx]
            and watch.entry_in(ev, mac, VNI) is False
        ):
            out.append(ev[0])
    return out


def test_takeover_given_back_while_it_waits():
    """gw1 serves exc, gw2 has exc and gw1's route of the MAC. Each message
    zebra's dataplane on gw2 sends waits. The outside program puts exc's
    address on gw2 and takes it off again while zebra's request for the
    bridge's own entry waits. Once all is done gw2's kernel has gw1's rows of
    the MAC, and gw2 does not serve."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    for node in (gw1, gw2):
        add_macvlan(node, EXC_DEV, SVI, EXC_MAC, mode=VRRP_MODE)
    addr(gw1, EXC_DEV, EXC_IP + "/32")
    try:
        configure(tgen, "gw1", exc=True)
        expect(check_delivery, gw1, EXC_MAC, True, count=30)
        configure(tgen, "gw2", exc=True)
        expect(check_peer_rows, gw2, EXC_MAC, "gw1", count=30)
        offset = log_size(gw2)
        slow = SlowDataplane(gw2, HELD)
        try:
            addr(gw2, EXC_DEV, EXC_IP + "/32")
            first_value(lambda: entry_asked(gw2, EXC_MAC, offset, "on"), count=120)
            addr(gw2, EXC_DEV, EXC_IP + "/32", add=False)
            first_value(lambda: entry_asked(gw2, EXC_MAC, offset, "off"), count=120)
        finally:
            slow.stop()
        expect(check_delivery, gw2, EXC_MAC, False, count=30)
        expect(check_peer_rows, gw2, EXC_MAC, "gw1", count=30)
        holds(check_peer_rows, gw2, EXC_MAC, "gw1", seconds=5)
    finally:
        remove_exc(tgen)
    expect(check_master, tgen, "gw1", count=60)


def test_filter_removal_overdue():
    """gw1 serves exc, gw2 has exc and gw1's route of the MAC. The outside
    program puts exc's address on gw2. The first message zebra's dataplane
    on gw2 sends then (the bridge's own entry) goes at once, each one after
    it waits longer than zebra waits for an answer, until zebra's removal
    of the drop filter of the MAC is past that deadline: the kernel
    does the removal, zebra's answer of it is overdue. gw2 is never without
    both the filter and the bridge's own entry, the bridge's row is local
    at each removal of the filter, and gw2 does not let gw1's route into its
    kernel while the filter is in. In the end gw2 serves exc. Without an
    overdue removal in zebra's log the run is inconclusive."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    for node in (gw1, gw2):
        add_macvlan(node, EXC_DEV, SVI, EXC_MAC, mode=VRRP_MODE)
    addr(gw1, EXC_DEV, EXC_IP + "/32")
    try:
        configure(tgen, "gw1", exc=True)
        expect(check_delivery, gw1, EXC_MAC, True, count=30)
        configure(tgen, "gw2", exc=True)
        expect(check_remote_mac, gw2, EXC_MAC, "gw1", count=30)
        expect(check_peer_rows, gw2, EXC_MAC, "gw1", count=30)
        offset = log_size(gw2)
        what = "the drop filter for %s off" % EXC_MAC

        def removal_overdue():
            removals = filter_requests(gw2, EXC_MAC, offset)
            if removals and past_deadline(gw2, removals[0], what, offset):
                return True
            return None

        watch = NetlinkWatch(gw2)
        slow = SlowDataplane(gw2, OVERDUE, when="2+")
        overdue = False
        try:
            addr(gw2, EXC_DEV, EXC_IP + "/32")
            _, result = topotest.run_and_expect(
                removal_overdue, True, count=120, wait=0.5
            )
            overdue = result is True
        finally:
            # what waits goes to the kernel now
            slow.stop()
        try:
            expect(check_delivery, gw2, EXC_MAC, True, count=90)
        finally:
            watch.stop()
        if not overdue:
            pytest.skip("inconclusive: no removal of the filter was overdue")
        bare = unprotected(watch, EXC_MAC)
        assert not bare, "gw2: neither filter nor entry of %s at %s: %s" % (
            EXC_MAC,
            bare,
            watch.events,
        )
        late = local_before_removals(watch, EXC_MAC)
        assert not late, "gw2: filter of %s removed without the entry at %s: %s" % (
            EXC_MAC,
            late,
            watch.events,
        )
        let_in = peer_rows_while_filter_in(watch, EXC_MAC)
        assert not let_in, "gw2: gw1's row of %s in at %s: %s" % (
            EXC_MAC,
            let_in,
            watch.events,
        )
        expect(check_own_rows, gw2, EXC_MAC, count=30)
    finally:
        remove_exc(tgen)
    expect(check_master, tgen, "gw1", count=60)


def test_entry_refused_keeps_peer_rows():
    """gw1 serves exc. gw2's bridge loses VLAN 100, the outside program puts
    exc's address on gw2 and then gw2 takes exc: the kernel refuses its
    bridge entry. While it refuses, gw2's kernel keeps gw1's bridge row on
    vxlan0 and has vxlan0's own row to gw1. The VLAN back, gw2 serves exc
    too."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    for node in (gw1, gw2):
        add_macvlan(node, EXC_DEV, SVI, EXC_MAC, mode=VRRP_MODE)
    addr(gw1, EXC_DEV, EXC_IP + "/32")
    try:
        configure(tgen, "gw1", exc=True)
        expect(check_delivery, gw1, EXC_MAC, True, count=30)
        gw2.cmd_raises("bridge vlan del vid %d dev bridge self" % VNI)
        try:
            addr(gw2, EXC_DEV, EXC_IP + "/32")
            configure(tgen, "gw2", exc=True)
            expect(check_peer_rows, gw2, EXC_MAC, "gw1", count=30)
            holds(check_peer_rows, gw2, EXC_MAC, "gw1", seconds=15)
        finally:
            gw2.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
            local_fdb(gw2, unique_mac("gw2", VNI), VNI)
        expect(check_delivery, gw2, EXC_MAC, True, count=30)
        expect(check_own_rows, gw2, EXC_MAC, count=30)
    finally:
        remove_exc(tgen)
    expect(check_master, tgen, "gw1", count=60)


def move_vni(node, vlan):
    "VNI 100 on vxlan0 of node to vlan, from VLAN 100."
    node.cmd_raises("bridge vlan add vid %d dev bridge self" % vlan)
    vni_map(node, VNI, add=False)
    node.cmd_raises("bridge vlan add vid %d dev vxlan0" % vlan)
    node.cmd_raises("bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vlan, VNI))


def move_back(node, vlan):
    node.cmd("bridge vlan del vid %d dev vxlan0" % vlan)
    node.cmd("bridge vlan del vid %d dev bridge self" % vlan)
    vni_map(node, VNI)


def test_vni_moves_to_another_vlan():
    """gw2 has gw1's route of both MACs. VNI 100 moves from VLAN 100 to
    VLAN 300 on gw2's vxlan0: gw2's bridge keeps no row of the MACs on VLAN
    100, and vxlan0's own rows of them stay as they were. Moved back, gw1
    is master."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    before = {}
    for mac in MACS:
        expect(check_peer_rows, gw2, mac, "gw1", count=30)
        before[mac] = fdb_rows(gw2, mac)[1]
    move_vni(gw2, MOVED_VLAN)
    try:

        def check():
            for mac in MACS:
                bridge, device = fdb_rows(gw2, mac)
                old = [r for r in bridge if r["vlan"] == VNI]
                if old:
                    return "gw2 %s: rows on the old VLAN %s" % (mac, old)
                if device != before[mac]:
                    return "gw2 %s: vxlan0's rows %s, before %s" % (
                        mac,
                        device,
                        before[mac],
                    )
            return None

        expect(check, count=30)
    finally:
        move_back(gw2, MOVED_VLAN)
        local_fdb(gw2, unique_mac("gw2", VNI), VNI)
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
