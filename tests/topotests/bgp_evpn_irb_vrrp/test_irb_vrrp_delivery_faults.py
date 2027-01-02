#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The local delivery of a vrrp set's MAC when the kernel refuses a step,
when something changes under it, and across a zebra restart. gw1 at
priority 150 is master, gw2 at 100 backup, vrrpd on both.

- zebra restarts on the backup: its drop filters are adopted as they are,
  the kernel reports no deletion of them.
- Two external-vrrp sets with MACs that are not VRRP MACs on the backup,
  the first removed, zebra restarted: the second keeps the filter found at
  its handle, none is deleted or added for it.
- The kernel refuses the bridge's own entry on the node becoming master
  (the bridge itself has no VLAN of the bridge domain): the node keeps its
  drop filter and stays held, its set names the refusal, and once the VLAN
  is back the node serves without any other event. Its drop filter or
  its protodown taken off by hand meanwhile, zebra puts it back.
- The kernel refuses the drop filter on the node leaving master (a filter
  of another at zebra's preference with another protocol): the node keeps
  the bridge's own entry until the filter is in, and its set names the
  refusal. The foreign filter removed, the node is held.
- The master loses the bridge's own entry of a MAC and the kernel refuses
  it back: the master no longer advertises the MAC.
- The kernel refuses the bridge's own entry on the node becoming master,
  then takes the set's IPv6 addresses off and refuses them back: the
  IPv6 entry waits for them, zebra sends no request for it meanwhile.
- gw2 takes over an external-vrrp set that gw1 serves while the kernel
  refuses gw2's bridge entry: gw2 keeps gw1's route of the MAC and does
  not advertise it until the entry is in. Also when gw2 takes the set
  while it holds the address already, with no drop filter before.
- gw2 takes the set exc while it holds the address already and the kernel
  takes its bridge entry: gw1's route of the MAC, received while the
  entry is asked of the kernel, is not installed over it.
- The master's VNI leaves its VXLAN device, its SVI, bridge and devices
  stay: the old realization is withdrawn, the node holds its devices and
  its drop filters instead of serving on. The VNI back, it is master again.
- The bridge domain renamed in one commit, VNI, SVI and devices the same:
  the backup's drop filters stay, the kernel reports no deletion of them.
- The master's group-id changed to one whose devices exist: the new
  devices are held until vrrpd reports master for the new binding, the
  report of the old instance does not carry over.
- The master's IPv4 device deleted and made again while its vrrpd is
  stopped: the new device is held, the report vrrpd gave for the old
  device does not carry over to the new binding.
- zebra's filter on the backup replaced by hand while zebra is down with
  one at its key that is no protection (it passes, matches part of the
  MAC, or has another key): zebra started puts its drop filter back.
- A protodown hold of another client (sharpd) on the backup's device while
  the set holds it is kept when the set lets the device go, and the set
  takes the device over from it again: the kernel never reports the
  device out of protodown in between.
- Another program's protodown reason on the backup's device while the set
  holds it: the node becoming master takes zebra's reason off, the device
  stays down for the other reason with no refusal named, the node does
  not advertise its MAC, and serves once that program lets go.
- A device no set names, protodown by zebra's reason when zebra starts
  (alone or with another program's reason): zebra takes its reason off
  and the flag follows the reasons left.
- zebra stopped while sharpd holds such a device: the kernel keeps the
  flag with zebra's reason, zebra started releases both.
- The IPv6 addresses zebra adds for a takeover carry no duplicate address
  detection.
- An ordinary configured IPv6 address of leaf3, which the kernel held with
  nodad, comes back without nodad when zebra installs it again.
"""

import json
import os
import re
import signal
import sys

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
    GROUP_ID,
    HOSTS,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VLL,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MAC4,
    VRRP_MAC6,
    VRRP_MODE,
    VMAC4_200,
    access_port,
    anycast_oper,
    check_delivery,
    check_held,
    check_master,
    check_protodown,
    check_remote_mac,
    check_role,
    check_routes,
    check_vteps,
    delivery_handle,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    ingress_filters,
    irb_routed,
    irb_vrrp,
    local_fdb,
    node_dataplane,
    protodown,
    start,
    unique_mac,
    vip,
    vip6,
    vrrp_set,
    zebra_mac,
)
from irb_edge_common import (
    DELIVERY_PREF,
    MODULE,
    VPLS,
    addr,
    bd,
    NetlinkWatch,
    add_macvlan,
    bridge_local,
    check_set_state,
    holds,
    keep_bgp,
    services,
    type2,
    vni_map,
    vpls,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
MACS = (VRRP_MAC4, VRRP_MAC6)
# a filter of another at zebra's preference, with another protocol
FOREIGN = (16, "ip", 0x1, "02:00:00:00:99:04")


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)
        access_port(node, "leaf3-eth2", ROUTED_VNI)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(
        mod,
        dataplane,
        vrrpd=GATEWAYS,
        hosts=dict(HOSTS, **ROUTED_HOST),
        sharpd=("gw2",),
    )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def set_priority(tgen, gw, priority):
    edit_ok(
        tgen.gears[gw],
        "merge",
        ROOT,
        gateway_services(gw, sets=[vrrp_set({"priority": priority})]),
    )


def filter_deleted(watch, mac):
    "The time the kernel reported zebra's filter of mac deleted, None if never."
    return watch.first("filter", "del", SVI, delivery_handle(mac))


def check_detail(node, text):
    detail = anycast_oper(node, VNI).get("advertise-detail", "")
    if text not in detail:
        return "%s: advertise-detail %r, expected %r in it" % (node.name, detail, text)
    return None


def check_not_advertised(tgen, node, mac):
    "The spine has no route of node for mac in the vrrp set's bridge domain."
    got = sorted(k for k in type2(tgen.gears["spine"], node, VNI) or {} if k[0] == mac)
    if got:
        return "%s: the spine has the routes %s of %s, expected none" % (
            node.name,
            got,
            mac,
        )
    return None


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both gateways take the set, gw1 is master of both families."
    tgen = _tgen()
    for gw in GATEWAYS:
        set_priority(tgen, gw, PRIORITY[gw])
    expect(check_master, tgen, "gw1", count=60)


def test_backup_restart_adopts_filters():
    """zebra killed and started again on the backup gw2: the kernel reports
    no deletion of zebra's filters, gw2 is held again."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    watch = NetlinkWatch(gw2)
    try:
        kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
        start_router_daemons(tgen, "gw2", ["zebra"])
        expect(check_master, tgen, "gw1", count=60)
        expect(check_held, gw2)
    finally:
        watch.stop()
    for mac in MACS:
        assert filter_deleted(watch, mac) is None, "%s: filter of %s deleted: %s" % (
            gw2.name,
            mac,
            watch.events,
        )


# two external-vrrp sets on the backup with MACs that are not VRRP MACs
EXT = (
    ("exa", "exa%d" % VNI, "02:00:00:00:a6:01", "10.0.%d.5" % VNI),
    ("exb", "exb%d" % VNI, "02:00:00:00:a6:02", "10.0.%d.6" % VNI),
)


def ext_set(name, mac, ip):
    return {"name": name, "redundancy-mode": "external-vrrp", "mac": mac, "ipv4": [ip]}


def filter_handles(node, mac):
    "The handles of zebra's filters of mac on the SVI."
    return [f[2] for f in zebra_filters(node) if f[3] == mac]


def test_restart_keeps_found_handle():
    """The backup gw2 has two external-vrrp sets whose MACs are not VRRP
    MACs, it serves neither: a filter for each. The first set removed,
    zebra killed and started again: the second set keeps the filter found
    at its handle, the kernel reports no deletion of it and no filter of
    its MAC at another handle."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    for _name, dev, mac, _ip in EXT:
        add_macvlan(gw2, dev, SVI, mac, mode=VRRP_MODE)
    sets = [vrrp_set({"priority": PRIORITY["gw2"]})]
    sets += [ext_set(name, mac, ip) for name, _dev, mac, ip in EXT]
    first, second = EXT[0][2], EXT[1][2]
    watch = None
    try:
        edit_ok(gw2, "merge", ROOT, gateway_services("gw2", sets=sets))
        for _name, _dev, mac, _ip in EXT:
            expect(
                lambda: None if len(filter_handles(gw2, mac)) == 1 else mac, count=30
            )
        handle = filter_handles(gw2, second)[0]
        edit_ok(gw2, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='exa']")
        expect(lambda: filter_handles(gw2, first) or None, count=30)
        watch = NetlinkWatch(gw2)
        kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
        start_router_daemons(tgen, "gw2", ["zebra"])
        expect(check_master, tgen, "gw1", count=60)
        holds(
            lambda: None
            if filter_handles(gw2, second) == [handle]
            else filter_handles(gw2, second),
            seconds=5,
        )
    finally:
        if watch:
            watch.stop()
        edit_ok(gw2, "remove", VPLS.format(bd(VNI)) + "/irb/anycast[name='exb']")
        for _name, dev, _mac, _ip in EXT:
            gw2.cmd("ip link del %s" % dev)
    svi = watch.ifindex[SVI]
    moved = [
        ev
        for ev in watch.events
        if ev[1] == "filter"
        and ev[3] == svi
        and (ev[2] == "del" and ev[4] == handle or ev[2] == "new" and ev[4] != handle)
        and ev[4] >= 0x5F000000
    ]
    assert not moved, "%s: the filter of %s at 0x%x moved: %s" % (
        gw2.name,
        second,
        handle,
        moved,
    )
    expect(check_master, tgen, "gw1", count=60)


def check_entry_refused(node):
    """node is master of both families, but the kernel refuses the bridge's
    own entry: its filters are in, its devices held, the set names it."""
    r = check_role(node, "master")
    if r:
        return r
    r = check_held(node)
    if r:
        return r
    return check_detail(node, "refused the bridge's own entry")


def test_entry_refused_keeps_node_held():
    """The bridge of gw2 loses the bridge domain's VLAN, gw1 drops its
    priority below gw2's: gw2 becomes master, the kernel refuses its entry,
    gw2 keeps its filters and devices held. The VLAN back, gw2 serves."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    gw2.cmd_raises("bridge vlan del vid %d dev bridge self" % VNI)
    try:
        set_priority(tgen, "gw1", 50)
        expect(check_entry_refused, gw2, count=60)
        holds(check_entry_refused, gw2, seconds=5)
    finally:
        gw2.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
        local_fdb(gw2, unique_mac("gw2", VNI), VNI)
    try:
        for mac in MACS:
            expect(check_delivery, gw2, mac, True, count=30)
    finally:
        set_priority(tgen, "gw1", PRIORITY["gw1"])
    expect(check_master, tgen, "gw1", count=60)


@pytest.mark.parametrize("protection", ["filter", "protodown"])
def test_blocked_promotion_restores_protection(protection):
    """gw2 becomes master while the kernel refuses its bridge entry, and
    stays held. Then its drop filter of the IPv4 MAC, or the protodown of
    its IPv6 device, is taken off by hand: zebra puts it back while the
    promotion waits for the entry."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    gw2.cmd_raises("bridge vlan del vid %d dev bridge self" % VNI)
    try:
        set_priority(tgen, "gw1", 50)
        expect(check_entry_refused, gw2, count=60)
        if protection == "filter":
            gw2.cmd_raises(
                "tc filter del dev %s ingress pref %d handle 0x%x protocol all flower"
                % (SVI, DELIVERY_PREF, delivery_handle(VRRP_MAC4))
            )
        else:
            gw2.cmd_raises(
                "ip link set %s protodown_reason %s off protodown off"
                % (VRRP_DEV6, FRR_REASON)
            )
        expect(check_entry_refused, gw2, count=30)
        holds(check_entry_refused, gw2, seconds=3)
    finally:
        gw2.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
        local_fdb(gw2, unique_mac("gw2", VNI), VNI)
    try:
        for mac in MACS:
            expect(check_delivery, gw2, mac, True, count=30)
    finally:
        set_priority(tgen, "gw1", PRIORITY["gw1"])
    expect(check_master, tgen, "gw1", count=60)


def check_entry_lost(tgen, node, mac):
    """node lost the bridge's own entry of mac and the kernel refuses it
    back: the set names the refusal, node does not advertise mac."""
    r = check_detail(node, "refused the bridge's own entry for %s" % mac)
    if r:
        return r
    return check_not_advertised(tgen, node, mac)


def test_entry_lost_ends_advertisement():
    """The bridge of the master gw1 loses its own entry of the IPv4 MAC
    and, right after, the bridge domain's VLAN: the kernel refuses the
    entry back, and gw1 no longer advertises the MAC. The VLAN back, gw1
    is master again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    # one batch: zebra puts the entry back before a second command could run
    gw1.cmd_raises(
        "printf 'fdb del %s dev bridge vlan %d self\\nvlan del vid %d dev bridge self\\n'"
        " | bridge -batch -" % (VRRP_MAC4, VNI, VNI)
    )
    try:
        expect(check_entry_lost, tgen, gw1, VRRP_MAC4, count=30)
        holds(check_entry_lost, tgen, gw1, VRRP_MAC4, seconds=3)
    finally:
        gw1.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
        local_fdb(gw1, unique_mac("gw1", VNI), VNI)
    expect(check_master, tgen, "gw1", count=60)


def entry_requests(node, mac, log):
    "How often zebra's log asks the kernel for the bridge's own entry of mac."
    sent = r"bridge row of MAC %s VLAN \d+ on \d+: [^\n]*, gateway on\b" % mac
    return len(re.findall(sent, log))


def zebra_log(node):
    return node.cmd_raises("cat %s/zebra.log" % node.gearlogdir)


def test_waiting_entry_sends_nothing():
    """gw2 becomes master while its bridge lacks the bridge domain's VLAN:
    the kernel refuses the bridge's own entries and zebra asks again after
    each backoff. Then the kernel takes the set's IPv6 addresses off gw2's
    IPv6 device and refuses them back (IPv6 disabled on it): the IPv6
    entry waits for them, and zebra asks the kernel for it no more, also
    once its backoff ran out. IPv6 and the VLAN back, gw2 serves."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    gw2.cmd_raises("bridge vlan del vid %d dev bridge self" % VNI)
    try:
        set_priority(tgen, "gw1", 50)
        expect(check_entry_refused, gw2, count=60)
        gw2.cmd_raises("sysctl -qw net.ipv6.conf.%s.disable_ipv6=1" % VRRP_DEV6)
        try:

            def refused():
                if "the kernel refused %s/" % vip6(VNI) in zebra_log(gw2):
                    return None
                return "%s: no refusal of %s in zebra's log" % (gw2.name, vip6(VNI))

            expect(refused, count=30)
            offset = len(zebra_log(gw2))

            def no_request():
                n = entry_requests(gw2, VRRP_MAC6, zebra_log(gw2)[offset:])
                if n:
                    return "%s: %d requests for the entry of %s while it waits" % (
                        gw2.name,
                        n,
                        VRRP_MAC6,
                    )
                return None

            # the backoff of a refused request is at most 10 s
            holds(no_request, seconds=12)
        finally:
            gw2.cmd_raises("sysctl -qw net.ipv6.conf.%s.disable_ipv6=0" % VRRP_DEV6)
    finally:
        gw2.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
        local_fdb(gw2, unique_mac("gw2", VNI), VNI)
    try:
        expect(check_master, tgen, "gw2", count=60)
    finally:
        set_priority(tgen, "gw1", PRIORITY["gw1"])
    expect(check_master, tgen, "gw1", count=60)


def check_filter_refused(node):
    """node is backup and its devices are protodown, the kernel refuses its
    drop filters: the bridge's own entries stay, the set names it."""
    r = check_role(node, "backup")
    if r:
        return r
    for mac in MACS:
        if not bridge_local(node, mac, VNI):
            return "%s: the entry of %s went before the filter was in" % (
                node.name,
                mac,
            )
    return check_detail(node, "refused the drop filter")


def test_filter_refused_keeps_entry():
    """A filter of another at zebra's preference with another protocol on
    the master gw1, gw1 drops its priority below gw2's: gw1 becomes backup,
    the kernel refuses its filters, the bridge's own entries stay. The
    foreign filter removed, gw1 is held."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    pref, proto, handle, mac = FOREIGN
    gw1.cmd_raises(
        "tc filter add dev %s ingress pref %d protocol %s handle 0x%x flower "
        "dst_mac %s action pass" % (SVI, pref, proto, handle, mac)
    )
    try:
        set_priority(tgen, "gw1", 50)
        # gw1 is not held while its filters are refused: no check_master()
        expect(check_role, tgen.gears["gw2"], "master", count=60)
        expect(check_filter_refused, gw1, count=30)
    finally:
        gw1.cmd_raises("tc filter del dev %s ingress pref %d" % (SVI, pref))
    expect(check_held, gw1, count=30)
    set_priority(tgen, "gw1", PRIORITY["gw1"])
    expect(check_master, tgen, "gw1", count=60)


# an external-vrrp set that gw1 serves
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


def check_takeover_unconfirmed(tgen, node):
    """node has the set exc's address but the kernel refuses its bridge
    entry: node keeps gw1's route of the MAC installed and advertises
    none of the set's MACs."""
    detail = anycast_oper(node, VNI, name="exc").get("advertise-detail", "")
    if "refused the bridge's own entry" not in detail:
        return "%s: advertise-detail of exc %r, expected the refused entry" % (
            node.name,
            detail,
        )
    r = check_remote_mac(node, EXC_MAC, "gw1")
    if r:
        return r
    return check_routes(tgen.gears["spine"], node, {ROUTED_VNI: [VMAC4_200]})


def test_takeover_waits_for_entry():
    """gw1 serves the external-vrrp set exc, gw2 has gw1's route of its MAC
    installed. gw2's bridge loses the bridge domain's VLAN and the outside
    program puts the address on gw2: the kernel refuses gw2's entry, so
    gw2 keeps gw1's route and does not advertise the MAC. The VLAN back,
    gw2 serves exc too."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        add_macvlan(node, EXC_DEV, SVI, EXC_MAC, mode=VRRP_MODE)
        if gw == "gw1":
            addr(node, EXC_DEV, EXC_IP + "/32")
        sets = [vrrp_set({"priority": PRIORITY[gw]}), EXC_SET]
        edit_ok(node, "merge", ROOT, gateway_services(gw, sets=sets))
    anycast = VPLS.format(bd(VNI)) + "/irb/anycast[name='exc']"
    try:
        expect(check_remote_mac, gw2, EXC_MAC, "gw1", count=60)
        gw2.cmd_raises("bridge vlan del vid %d dev bridge self" % VNI)
        try:
            addr(gw2, EXC_DEV, EXC_IP + "/32")
            expect(check_takeover_unconfirmed, tgen, gw2, count=30)
            holds(check_takeover_unconfirmed, tgen, gw2, seconds=5)
        finally:
            gw2.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
            local_fdb(gw2, unique_mac("gw2", VNI), VNI)
        expect(check_delivery, gw2, EXC_MAC, True, count=30)
    finally:
        for gw in GATEWAYS:
            edit_ok(tgen.gears[gw], "remove", anycast)
            tgen.gears[gw].cmd("ip link del %s" % EXC_DEV)
    expect(check_master, tgen, "gw1", count=60)


def test_first_takeover_keeps_peer_route():
    """gw1 serves the external-vrrp set exc. gw2's bridge loses the bridge
    domain's VLAN, the outside program puts the address on gw2's device,
    and only then gw2 takes the set: its first delivery of the MAC serves
    at once, without a drop filter before it, and the kernel refuses its
    bridge entry. gw2 keeps gw1's route of the MAC installed and does not
    advertise the MAC. The VLAN back, gw2 serves exc too."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    for node in (gw1, gw2):
        add_macvlan(node, EXC_DEV, SVI, EXC_MAC, mode=VRRP_MODE)
    addr(gw1, EXC_DEV, EXC_IP + "/32")
    sets = {gw: [vrrp_set({"priority": PRIORITY[gw]}), EXC_SET] for gw in GATEWAYS}
    anycast = VPLS.format(bd(VNI)) + "/irb/anycast[name='exc']"
    try:
        edit_ok(gw1, "merge", ROOT, gateway_services("gw1", sets=sets["gw1"]))
        expect(check_delivery, gw1, EXC_MAC, True, count=30)
        gw2.cmd_raises("bridge vlan del vid %d dev bridge self" % VNI)
        try:
            addr(gw2, EXC_DEV, EXC_IP + "/32")
            edit_ok(gw2, "merge", ROOT, gateway_services("gw2", sets=sets["gw2"]))
            expect(check_takeover_unconfirmed, tgen, gw2, count=30)
            holds(check_takeover_unconfirmed, tgen, gw2, seconds=5)
        finally:
            gw2.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
            local_fdb(gw2, unique_mac("gw2", VNI), VNI)
        expect(check_delivery, gw2, EXC_MAC, True, count=30)
    finally:
        for node in (gw1, gw2):
            edit_ok(node, "remove", anycast)
            node.cmd("ip link del %s" % EXC_DEV)
    expect(check_master, tgen, "gw1", count=60)


def check_takeover_entry(tgen, node):
    """node serves exc: its bridge holds its own entry of the MAC, no
    drop filter, and it keeps no route of gw1 for the MAC."""
    r = check_delivery(node, EXC_MAC, True)
    if r:
        return r
    m = zebra_mac(node, VNI, EXC_MAC)
    if m and m.get("type") == "remote":
        return "%s: %s is %s, expected no remote MAC" % (node.name, EXC_MAC, m)
    return None


def test_first_takeover_keeps_own_entry():
    """gw1 serves the external-vrrp set exc, which gw2 does not have yet.
    The outside program puts the address on gw2's device, and only
    then gw2 takes the set: its first delivery of the MAC serves at once,
    while its bridge entry is asked of the kernel. gw1's route is not
    installed over it: gw2's bridge keeps its own entry."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    for node in (gw1, gw2):
        add_macvlan(node, EXC_DEV, SVI, EXC_MAC, mode=VRRP_MODE)
    addr(gw1, EXC_DEV, EXC_IP + "/32")
    sets = {gw: [vrrp_set({"priority": PRIORITY[gw]}), EXC_SET] for gw in GATEWAYS}
    anycast = VPLS.format(bd(VNI)) + "/irb/anycast[name='exc']"
    try:
        edit_ok(gw1, "merge", ROOT, gateway_services("gw1", sets=sets["gw1"]))
        expect(check_delivery, gw1, EXC_MAC, True, count=30)
        addr(gw2, EXC_DEV, EXC_IP + "/32")
        edit_ok(gw2, "merge", ROOT, gateway_services("gw2", sets=sets["gw2"]))
        expect(check_takeover_entry, tgen, gw2, count=30)
        holds(check_takeover_entry, tgen, gw2, seconds=5)
    finally:
        for node in (gw1, gw2):
            edit_ok(node, "remove", anycast)
            node.cmd("ip link del %s" % EXC_DEV)
    expect(check_master, tgen, "gw1", count=60)


def test_master_loses_vni():
    """VNI 100 leaves vxlan0 of the master gw1, its SVI, bridge and devices
    stay: gw1 holds its devices and its drop filters, gw2 becomes master.
    The VNI back, gw1 is master again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    vni_map(gw1, VNI, add=False)
    try:
        expect(check_held, gw1, count=30)
        for mac in MACS:
            r = check_delivery(gw1, mac, False)
            assert r is None, r
    finally:
        vni_map(gw1, VNI)
    expect(check_master, tgen, "gw1", count=60)


def renamed(node, name):
    """The whole services configuration of node with the vrrp bridge domain
    named name."""
    v = vpls(
        VNI, irb_vrrp(node.name, sets=[vrrp_set({"priority": PRIORITY[node.name]})])
    )
    v["name"] = name
    return keep_bgp(node, services(v, vpls(ROUTED_VNI, irb_routed(node.name))))


def zebra_filters(node):
    return [f for f in ingress_filters(node) if f[0] == 16]


def test_bridge_domain_renamed():
    """The backup's bridge domain renamed in one commit: zebra's filters of
    both MACs stay, the kernel reports no deletion of them."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    before = zebra_filters(gw2)
    assert len(before) == 2, before
    watch = NetlinkWatch(gw2)
    try:
        edit_ok(gw2, "replace", ROOT, renamed(gw2, "bd100-renamed"))
        holds(
            lambda: None if zebra_filters(gw2) == before else zebra_filters(gw2),
            seconds=5,
        )
    finally:
        watch.stop()
        edit_ok(gw2, "replace", ROOT, renamed(gw2, "bd%d" % VNI))
    for mac in MACS:
        assert filter_deleted(watch, mac) is None, "filter of %s deleted: %s" % (
            mac,
            json.dumps(watch.events),
        )
    expect(check_master, tgen, "gw1", count=60)


@pytest.mark.parametrize(
    "what, match",
    [
        ("action pass", "dst_mac %s action pass"),
        ("a part of the MAC", "dst_mac %s/ff:ff:ff:ff:ff:00 action drop"),
        ("another key", "dst_mac %s src_mac 02:00:00:00:99:05 action drop"),
    ],
)
def test_filter_not_protection_replaced(what, match):
    """zebra on the backup gw2 stopped, its filter of the IPv4 MAC replaced
    by hand with one at its key that is no protection (what), zebra
    started: it puts its drop filter back in place, gw2 is held. The
    kernel takes no other mask or key in place of a filter, so the hand's
    filter goes in after a delete, while zebra is down."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    handle = delivery_handle(VRRP_MAC4)
    kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
    try:
        gw2.cmd_raises(
            "tc filter del dev %s ingress pref 16 handle 0x%x protocol all flower"
            % (SVI, handle)
        )
        gw2.cmd_raises(
            "tc filter add dev %s ingress pref 16 handle 0x%x protocol all flower %s"
            % (SVI, handle, match % VRRP_MAC4)
        )
    finally:
        start_router_daemons(tgen, "gw2", ["zebra"])

    def restored():
        want = (16, "all", handle, VRRP_MAC4, 1)
        got = [f for f in zebra_filters(gw2) if f[2] == handle]
        return None if got == [want] else "%s: %s, expected %s" % (what, got, want)

    expect(restored, count=60)
    expect(check_master, tgen, "gw1", count=60)


NEW_GROUP = 3
NEW_DEVS = {
    "vr3": "00:00:5e:00:01:%02x" % NEW_GROUP,
    "vr3v6": "00:00:5e:00:02:%02x" % NEW_GROUP,
}


def check_new_held(node):
    "The devices of NEW_GROUP are protodown for the set, their MACs not delivered."
    for dev, mac in NEW_DEVS.items():
        r = check_protodown(node, dev) or check_delivery(node, mac, False)
        if r:
            return r
    return None


def test_group_id_change_starts_unserved():
    """The master gw1's set moves to group-id 3, whose devices exist on
    vlan100: they are held, vrrpd's master report of group-id 2 does not
    make them serve. Back at group-id 2, gw1 is master again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    for dev, mac in NEW_DEVS.items():
        add_macvlan(gw1, dev, SVI, mac, mode=VRRP_MODE)
    try:
        edit_ok(
            gw1,
            "merge",
            ROOT,
            gateway_services(
                "gw1",
                sets=[vrrp_set({"group-id": NEW_GROUP, "priority": PRIORITY["gw1"]})],
            ),
        )
        # the new instance's master down interval is about 3.4 s: the
        # looks end well before it
        expect(check_new_held, gw1, count=5, wait=0.2)
        holds(check_new_held, gw1, seconds=1)
    finally:
        set_priority(tgen, "gw1", PRIORITY["gw1"])
        edit_ok(
            gw1,
            "merge",
            ROOT,
            gateway_services(
                "gw1",
                sets=[vrrp_set({"group-id": GROUP_ID, "priority": PRIORITY["gw1"]})],
            ),
        )
        for dev in NEW_DEVS:
            gw1.cmd("ip link del %s" % dev)
    expect(check_master, tgen, "gw1", count=60)


VRRPD_PID = "/var/run/frr/vrrpd.pid"


def check_held_by_zebra(node, dev, mac):
    """dev is protodown for the set in the kernel and in zebra, its MAC not
    delivered. Asks zebra alone: a vtysh that greets every daemon waits on
    a stopped one."""
    k = json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    z = node.vtysh_cmd("show interface %s json" % dev, isjson=True, daemon="zebra")
    z = z.get(dev, {})
    reason = z.get("protodownReason") or ""
    if (
        not k.get("proto_down")
        or z.get("protodown") != "on"
        or "services" not in reason
    ):
        return "%s %s: kernel %s, zebra %s %s, expected protodown for the set" % (
            node.name,
            dev,
            k.get("proto_down"),
            z.get("protodown"),
            reason,
        )
    return check_delivery(node, mac, False)


def test_device_made_again_starts_unserved():
    """vrrpd on the master gw1 stopped, its IPv4 device deleted and made
    again: zebra binds the instance to the new device, which is held, the
    master report vrrpd gave for the old device does not make it serve.
    vrrpd continued, gw1 is master again."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    assert gw1.signal_locked_pidfile(
        VRRPD_PID, signal.SIGSTOP
    ), "gw1: vrrpd not stopped"
    try:
        gw1.cmd_raises("ip link del %s" % VRRP_DEV4)
        add_macvlan(gw1, VRRP_DEV4, SVI, VRRP_MAC4, mode=VRRP_MODE)
        addr(gw1, VRRP_DEV4, vip(VNI) + "/32")
        # well inside the master down interval of gw2 (about 3.6 s)
        expect(check_held_by_zebra, gw1, VRRP_DEV4, VRRP_MAC4, count=5, wait=0.2)
        holds(check_held_by_zebra, gw1, VRRP_DEV4, VRRP_MAC4, seconds=1)
    finally:
        gw1.signal_locked_pidfile(VRRPD_PID, signal.SIGCONT)
    expect(check_master, tgen, "gw1", count=60)


def check_client_hold(node, dev, services):
    """dev is protodown in the kernel and in zebra: for the set (services),
    whose reason masks the others' while it holds the device, or else for
    sharpd alone."""
    kernel, zebra, reason = protodown(node, dev)
    reason = reason or ""
    want = "services" if services else "sharp"
    other = "sharp" if services else "services"
    if not kernel or zebra != "on" or want not in reason or other in reason:
        return "%s %s: kernel %s, zebra %s %s, expected protodown for %s alone" % (
            node.name,
            dev,
            kernel,
            zebra,
            reason,
            want,
        )
    return None


def test_client_hold_kept_across_set():
    """sharpd holds the backup gw2's IPv4 device while the set holds it.
    The set removed on gw2: the device stays protodown for sharpd. The set
    back: it takes the device over. sharpd lets go: the set still holds
    it. The kernel reports the device out of protodown at no time."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    anycast = VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']"
    watch = NetlinkWatch(gw2)
    try:
        gw2.vtysh_cmd("sharp interface %s protodown" % VRRP_DEV4)
        expect(check_client_hold, gw2, VRRP_DEV4, True)
        edit_ok(gw2, "remove", anycast)
        expect(check_client_hold, gw2, VRRP_DEV4, False)
        set_priority(tgen, "gw2", PRIORITY["gw2"])
        expect(check_client_hold, gw2, VRRP_DEV4, True)
        gw2.vtysh_cmd("no sharp interface %s protodown" % VRRP_DEV4)
        expect(check_held, gw2)
    finally:
        watch.stop()
        gw2.vtysh_cmd("no sharp interface %s protodown" % VRRP_DEV4)
        set_priority(tgen, "gw2", PRIORITY["gw2"])
    released = watch.first("link", VRRP_DEV4, 0)
    assert released is None, "%s %s: out of protodown at %s: %s" % (
        gw2.name,
        VRRP_DEV4,
        released,
        watch.events,
    )
    expect(check_master, tgen, "gw1", count=60)


# a protodown reason of another program, and zebra's own (its default bit)
OTHER_REASON = "1"
FRR_REASON = "7"


def kernel_reasons(node, dev):
    "The protodown reasons the kernel reports for dev, as strings."
    k = json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    return {str(r) for r in k.get("proto_down_reason", [])}


def check_reason_released(node, dev):
    """node is master of the set, the kernel holds dev protodown for the
    other program's reason alone: zebra's reason is off, the set names no
    refused protodown step."""
    r = check_role(node, "master")
    if r:
        return r
    reasons = kernel_reasons(node, dev)
    if reasons != {OTHER_REASON}:
        return "%s %s: the kernel reports the reasons %s, expected %s alone" % (
            node.name,
            dev,
            sorted(reasons),
            OTHER_REASON,
        )
    detail = anycast_oper(node, VNI).get("advertise-detail", "")
    if "refused protodown" in detail:
        return "%s: advertise-detail %r names a refused protodown" % (node.name, detail)
    return None


def check_down_not_advertised(tgen, node):
    """node, master of both families, does not advertise the IPv4 MAC,
    whose device is protodown for another program: the set reads
    device-down. It advertises the IPv6 MAC."""
    r = check_not_advertised(tgen, node, VRRP_MAC4)
    if r:
        return r
    if not any(k[0] == VRRP_MAC6 for k in type2(tgen.gears["spine"], node, VNI) or {}):
        return "%s: the spine has no route of %s" % (node.name, VRRP_MAC6)
    return check_set_state(node, VNI, "device-down", "anycast", "gw")


def test_reason_released_under_another_reason():
    """Another program holds the backup gw2's IPv4 device protodown by its
    own reason while the set holds it. gw2 at priority 200 becomes master:
    the kernel keeps the device down for the other reason, zebra's reason
    is off and the set names no refusal. gw2 does not advertise the IPv4
    MAC while the device is down. The other reason and the flag cleared
    by that program: gw2 serves."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    gw2.cmd_raises("ip link set %s protodown_reason %s on" % (VRRP_DEV4, OTHER_REASON))
    try:
        expect(
            lambda: None
            if kernel_reasons(gw2, VRRP_DEV4) == {OTHER_REASON, FRR_REASON}
            else "reasons %s" % sorted(kernel_reasons(gw2, VRRP_DEV4)),
            count=30,
        )
        set_priority(tgen, "gw2", 200)
        expect(check_reason_released, gw2, VRRP_DEV4, count=60)
        holds(check_reason_released, gw2, VRRP_DEV4, seconds=3)
        expect(check_down_not_advertised, tgen, gw2, count=30)
        holds(check_down_not_advertised, tgen, gw2, seconds=3)
    finally:
        gw2.cmd(
            "ip link set %s protodown_reason %s off protodown off"
            % (VRRP_DEV4, OTHER_REASON)
        )
    try:
        expect(check_master, tgen, "gw2", count=60)
    finally:
        set_priority(tgen, "gw2", PRIORITY["gw2"])
    expect(check_master, tgen, "gw1", count=60)


# a device of gw2 that no set names (a macvlan: protodown needs a
# device that supports it), and the device it is stacked on
PLAIN = "pd0"
LOWER = "pd1"


def daemon_gone(node, daemon):
    out = node.cmd("vtysh -d %s -c 'show version' 2>&1" % daemon)
    return None if "is not running" in out or "Exiting" in out else out


def stop_daemon(node, daemon):
    "End daemon on node with SIGTERM, as an operator stops it."
    assert node.signal_locked_pidfile("/var/run/frr/%s.pid" % daemon, signal.SIGTERM)
    expect(daemon_gone, node, daemon)


def kernel_protodown(node, dev):
    "(flag, reasons) of dev as the kernel reports them."
    k = json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    return k.get("proto_down", False), {str(r) for r in k.get("proto_down_reason", [])}


def check_kernel_protodown(node, dev, flag, reasons):
    got = kernel_protodown(node, dev)
    if got != (flag, set(reasons)):
        return (
            "%s %s: the kernel reports protodown %s for the reasons %s, expected %s %s"
            % (
                node.name,
                dev,
                got[0],
                sorted(got[1]),
                flag,
                sorted(reasons),
            )
        )
    return None


def check_plain(node, flag, reasons, zebra_reason):
    """PLAIN as the kernel has it (flag, reasons) and as zebra has it: on
    with zebra_reason in its reasons, for nobody if that is empty, or off if
    zebra_reason is None."""
    r = check_kernel_protodown(node, PLAIN, flag, reasons)
    if r:
        return r
    _, zebra, reason = protodown(node, PLAIN)
    if zebra_reason is None and zebra != "off":
        return "%s %s: zebra protodown %s %s, expected off" % (
            node.name,
            PLAIN,
            zebra,
            reason,
        )
    if zebra_reason is not None and (
        zebra != "on" or zebra_reason not in (reason or "")
    ):
        return "%s %s: zebra protodown %s %s, expected on for %s" % (
            node.name,
            PLAIN,
            zebra,
            reason,
            zebra_reason,
        )
    return None


def plain_device(node, kind):
    "PLAIN, of no set. The kernel holds a macvlan or VXLAN device down, no dummy one."
    node.cmd_raises("ip link add %s type dummy" % LOWER)
    if kind == "macvlan":
        opts = "link %s name %s type macvlan mode bridge" % (LOWER, PLAIN)
    else:
        opts = "name %s type vxlan id 9999 dstport 4999" % PLAIN
    node.cmd_raises("ip link add %s" % opts)
    node.cmd_raises("ip link set %s up" % LOWER)
    node.cmd_raises("ip link set %s up" % PLAIN)


def drop_plain_device(node):
    for dev in (PLAIN, LOWER):
        node.cmd("ip link del %s" % dev)


@pytest.mark.parametrize(
    "kind, other, after",
    [
        ("vxlan", False, (False, (), None)),
        ("vxlan", True, (True, (OTHER_REASON,), "external")),
        ("macvlan", False, (True, (FRR_REASON,), "")),
        ("macvlan", True, (True, (OTHER_REASON, FRR_REASON), "external")),
    ],
)
def test_startup_leaves_flag_with_reasons(kind, other, after):
    """A device of gw2 that no set names is protodown by zebra's reason, as
    an earlier zebra left it, and (other) by another program's reason
    too. zebra started takes its reason off: the flag goes with it, or
    stays for the other program's reason alone. A macvlan can be a gateway's
    device: it stays as it is."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    plain_device(gw2, kind)
    try:
        kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
        reasons = [FRR_REASON] + ([OTHER_REASON] if other else [])
        for r in reasons:
            gw2.cmd_raises("ip link set %s protodown_reason %s on" % (PLAIN, r))
        gw2.cmd_raises("ip link set %s protodown on" % PLAIN)
        start_router_daemons(tgen, "gw2", ["zebra"])
        expect(check_plain, gw2, *after, count=30)
        holds(check_plain, gw2, *after, seconds=3)
    finally:
        gw2.cmd(
            "ip link set %s protodown_reason %s off protodown off"
            % (PLAIN, OTHER_REASON)
        )
        drop_plain_device(gw2)
    expect(check_master, tgen, "gw1", count=60)
    expect(check_held, gw2)


def test_exit_leaves_flag_with_reasons():
    """sharpd holds a device of gw2 that no set names protodown. zebra
    stopped: the kernel keeps the device down with zebra's reason, flag
    and reason together. zebra started again, sharpd's hold is not in
    the new run: the device is protodown for no one."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    plain_device(gw2, "vxlan")
    try:
        gw2.vtysh_cmd("sharp interface %s protodown" % PLAIN)
        expect(check_plain, gw2, True, (FRR_REASON,), "sharp", count=30)
        stop_daemon(gw2, "zebra")
        try:
            down = check_kernel_protodown(gw2, PLAIN, True, (FRR_REASON,))
        finally:
            start_router_daemons(tgen, "gw2", ["zebra"])
        assert down is None, down
        expect(check_plain, gw2, False, (), None, count=30)
        holds(check_plain, gw2, False, (), None, seconds=3)
    finally:
        gw2.vtysh_cmd("no sharp interface %s protodown" % PLAIN)
        drop_plain_device(gw2)
    expect(check_master, tgen, "gw1", count=60)
    expect(check_held, gw2)


def addr6_flags(node, dev, ip):
    """The flags the kernel reports for the address ip on dev (nodad,
    tentative, dadfailed), None if dev does not have it."""
    out = json.loads(node.cmd_raises("ip -6 -j addr show dev %s" % dev))
    for a in out[0].get("addr_info", []) if out else []:
        if a.get("local") == ip:
            return {f for f in ("nodad", "tentative", "dadfailed") if a.get(f)}
    return None


def check_addr_nodad(node, dev, ip):
    "ip is on dev, added without duplicate address detection and usable."
    flags = addr6_flags(node, dev, ip)
    if flags != {"nodad"}:
        return "%s %s: %s has the flags %s, expected nodad alone" % (
            node.name,
            dev,
            ip,
            flags,
        )
    return None


def test_takeover_addresses_without_dad():
    """gw2 at priority 200 takes over, then gw1 again: each time the new
    master's IPv6 addresses of the set, the virtual link-local too, are
    added without duplicate address detection, none is tentative."""
    tgen = _tgen()
    try:
        set_priority(tgen, "gw2", 200)
        expect(check_master, tgen, "gw2", count=60)
        for ip in (vip6(VNI), VLL):
            expect(check_addr_nodad, tgen.gears["gw2"], VRRP_DEV6, ip, count=5)
    finally:
        set_priority(tgen, "gw2", PRIORITY["gw2"])
    expect(check_master, tgen, "gw1", count=60)
    for ip in (vip6(VNI), VLL):
        expect(check_addr_nodad, tgen.gears["gw1"], VRRP_DEV6, ip, count=5)


PLAIN_ADDR = "2001:db8:77::1"


def check_plain_addr(node, dev, nodad):
    """dev of node has PLAIN_ADDR in the kernel, with nodad or without, and
    zebra has it on dev too."""
    flags = addr6_flags(node, dev, PLAIN_ADDR)
    if flags is None or ("nodad" in flags) != nodad:
        return "%s %s: %s has the flags %s, expected nodad %s" % (
            node.name,
            dev,
            PLAIN_ADDR,
            flags,
            nodad,
        )
    z = node.vtysh_cmd("show interface %s json" % dev, isjson=True).get(dev, {})
    have = [a.get("address") for a in z.get("ipAddresses", [])]
    if "%s/64" % PLAIN_ADDR not in have:
        return "%s %s: zebra has the addresses %s" % (node.name, dev, have)
    return None


def test_plain_address_takes_no_nodad():
    """leaf3, which has no gateway set, holds an IPv6 address with nodad
    that zebra's configuration names too. The device goes down, the
    address is deleted, and the device up again: zebra installs the address
    from its configuration without nodad. What the kernel reported of an
    address is no setting of zebra's."""
    tgen = _tgen()
    leaf3 = tgen.gears["leaf3"]
    dev = "plain6"
    leaf3.cmd_raises("ip link add %s type dummy" % dev)
    leaf3.cmd_raises("ip link set %s up" % dev)
    leaf3.cmd_raises("ip -6 addr add %s/64 dev %s nodad" % (PLAIN_ADDR, dev))
    try:
        leaf3.vtysh_cmd(
            "configure terminal\ninterface %s\nipv6 address %s/64" % (dev, PLAIN_ADDR)
        )
        expect(check_plain_addr, leaf3, dev, True, count=30)
        leaf3.cmd_raises("ip link set %s down" % dev)
        leaf3.cmd("ip -6 addr del %s/64 dev %s" % (PLAIN_ADDR, dev))
        expect(
            lambda: None
            if addr6_flags(leaf3, dev, PLAIN_ADDR) is None
            else "%s still has %s" % (dev, PLAIN_ADDR),
            count=30,
        )
        leaf3.cmd_raises("ip link set %s up" % dev)
        expect(check_plain_addr, leaf3, dev, False, count=30)
    finally:
        leaf3.vtysh_cmd(
            "configure terminal\ninterface %s\nno ipv6 address %s/64"
            % (dev, PLAIN_ADDR)
        )
        leaf3.cmd("ip link del %s" % dev)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
