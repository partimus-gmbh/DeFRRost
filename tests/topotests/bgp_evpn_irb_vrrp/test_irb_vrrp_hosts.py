#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Hosts behind a gateway pair of a redundancy-mode vrrp set, vrrpd on both
gateways, gw1 at priority 150 (master), gw2 at 100 (backup).

h2 behind the backup gw2 pings h4, a host behind leaf3 in the routed
bridge domain (VNI 200). A request that a gateway routes reaches h4 with
the MAC of that gateway's SVI vlan200 as source, so a capture on h4 names
the gateways that routed it. Only the master routes: what reaches h4
through the backup is nothing, in each state the backup's bridge can hold
for the set's IPv4 MAC: no entry, the operator's `self local` entry, and a
sticky static entry toward the master (the install of the master's route).

zebra owns the local delivery of the set's MACs: the master has the
bridge's own entry for each and none of zebra's drop filters, the backup
has zebra's drop filter for each on the SVI's clsact ingress (preference
16, handle 0x5e0001VV and 0x5e0002VV) and no entry. The operator's clsact
and filter on the backup's SVI stay, zebra creates a clsact where none is
and never removes one. A filter of zebra's deleted by hand, a clsact
deleted by hand, a filter in zebra's range on the master and one left
while zebra was down: zebra restores what its sets want and removes the
others. A failover moves the entries and the filters.

Two kernel facts the backup's dataplane rests on, each seen in a capture
on an underlay port:

- Split horizon: a frame from the fabric for a MAC whose entry points to
  the fabric is not sent back to it. leaf3 floods a frame for an unknown
  MAC to both gateways, gw2 has that MAC toward gw1: gw1 receives it from
  leaf3 only.
- Neighbor suppression on the VXLAN port keeps a gratuitous ARP from the
  fabric: the master's gratuitous ARP from its macvlan leaves gw1's
  underlay port with neigh_suppress off and does not with it on.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

from lib import topotest
from lib.topogen import get_topogen

from scapy.all import rdpcap
from scapy.layers.inet import IP
from scapy.layers.l2 import ARP, Ether
from scapy.layers.vxlan import VXLAN

from vrrp_common import (
    DELIVERY_PREF,
    GATEWAYS,
    HOSTS,
    NODE_LO,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MAC4,
    VRRP_MAC6,
    access_port,
    anycast_oper,
    check_held,
    check_master,
    check_protodown,
    check_remote_mac,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    ingress_filters,
    local_fdb,
    node_dataplane,
    start,
    unique_mac,
    vip,
    vrrp_set,
    zebra_filter,
)
from lib.common_config import kill_router_daemons, start_router_daemons
from irb_edge_common import echo_routers, ping
from irb_receive_common import receive_state
from lib.scapy_capture import start_capture, stop_capture

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
H4 = ROUTED_HOST["h4"]["ip"]
# a MAC no node has, for the split horizon check
STRAY_MAC = "02:00:00:00:99:01"
STRAY_ETHERTYPE = "88b5"
# the operator's filter on gw2's SVI, at a preference before zebra's
OPERATOR = (1, "all", 0x1, "02:00:00:00:99:03")
# a filter in zebra's range at its preference that no set of gw2 wants
LEFTOVER = (DELIVERY_PREF, "all", 0x5F000009, STRAY_MAC)

SEND = r"""
import socket, sys

dev, dst, src, ethertype, payload, count = sys.argv[1:7]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
frame = b"".join(
    bytes.fromhex(x.replace(":", "")) for x in (dst, src, ethertype, payload)
)
for _ in range(int(count)):
    s.send(frame.ljust(60, b"\0"))
"""


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
        if node.name == "gw2":
            # the operator's clsact and filter on the backup's SVI
            node.cmd_raises("tc qdisc add dev %s clsact" % SVI)
            add_operator_filter(node)
    else:
        # leaf3: h3 on leaf3-eth1, h4 on leaf3-eth2
        node_dataplane(node)
        access_port(node, "leaf3-eth2", ROUTED_VNI)


def add_operator_filter(node):
    node.cmd_raises(
        "tc filter add dev %s ingress pref %d protocol all handle 0x%x flower "
        "dst_mac %s action pass" % (SVI, OPERATOR[0], OPERATOR[2], OPERATOR[3])
    )


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **ROUTED_HOST))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def send_frames(node, dev, dst, src, ethertype, payload, count=5):
    "Send count raw frames out of dev of node."
    rc, _, err = node.net.cmd_status(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            SEND,
            dev,
            dst,
            src,
            ethertype,
            payload,
            str(count),
        ]
    )
    assert rc == 0, "send on %s %s: %s" % (node.name, dev, err)


def host_mac(host):
    out = json.loads(host.cmd_raises("ip -j link show dev %s-eth0" % host.name))
    return out[0]["address"]


class UnderlayCapture:
    "The VXLAN frames on a node's underlay port, from now until stop()."

    count = 0

    def __init__(self, node):
        UnderlayCapture.count += 1
        self.node = node
        self.path = os.path.join(
            get_topogen().logdir,
            "underlay-%s-%d.pcap" % (node.name, UnderlayCapture.count),
        )
        self.proc = start_capture(
            node, "%s-eth0" % node.name, self.path, "udp port 4789"
        )

    def stop(self):
        "[(outer source address, inner frame)] in the order seen."
        stop_capture(self.node, self.proc, self.path)
        return [
            (p[IP].src, p[VXLAN].payload)
            for p in rdpcap(self.path)
            if VXLAN in p and Ether in p[VXLAN].payload
        ]


#
# the bridge's entries for the set's IPv4 MAC on the backup
#


def fdb_entries(node, mac, vid=VNI):
    "The bridge's entries of mac on vid."
    out = json.loads(node.cmd_raises("bridge -j fdb show br bridge") or "[]")
    return [e for e in out if e.get("mac") == mac and e.get("vlan") == vid]


def fdb_clear(node, mac, vid=VNI):
    "Remove the local and the static entries of mac on vid."
    node.cmd("bridge fdb del %s dev bridge vlan %d self" % (mac, vid))
    node.cmd("bridge fdb del %s dev vxlan0 vlan %d master" % (mac, vid))
    node.cmd(
        "bridge fdb del %s dev vxlan0 dst %s src_vni %d self"
        % (mac, NODE_LO["gw1"], vid)
    )


def fdb_sticky(node, mac, toward, vid=VNI):
    """A sticky static entry of mac on vid toward the VTEP of toward: the
    bridge's entry on vxlan0 and vxlan0's own toward that VTEP."""
    node.cmd_raises(
        "bridge fdb replace %s dev vxlan0 vlan %d master static sticky" % (mac, vid)
    )
    node.cmd_raises(
        "bridge fdb replace %s dev vxlan0 dst %s src_vni %d self static"
        % (mac, NODE_LO[toward], vid)
    )


def check_fdb_state(node, mac, state, vid=VNI):
    """The bridge holds mac on vid in state: none (no entry), local (the
    bridge's own), sticky (static sticky on vxlan0)."""
    entries = fdb_entries(node, mac, vid)
    if state == "none":
        ok = not entries
    elif state == "local":
        ok = any(e.get("ifname") == "bridge" for e in entries)
    else:
        ok = any(
            e.get("ifname") == "vxlan0" and "sticky" in e.get("flags", [])
            for e in entries
        )
    if ok:
        return None
    return "%s: %s vlan %d is not %s: %s" % (node.name, mac, vid, state, entries)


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
        edit_ok(
            tgen.gears[gw],
            "merge",
            ROOT,
            gateway_services(gw, sets=[vrrp_set({"priority": PRIORITY[gw]})]),
        )
    expect(check_master, tgen, "gw1", count=60)


def test_hosts_reach():
    "h2 reaches h4 in the other subnet, and h1 reaches it."
    tgen = _tgen()
    for host in ("h1", "h2"):
        expect(ping, tgen.gears[host], H4)


def test_kernel_split_horizon():
    """gw2 has STRAY_MAC toward gw1. h3 sends frames to it, leaf3 has no
    entry and floods them to both gateways. gw2 receives them from the
    fabric and does not send them back: gw1 receives each from leaf3 and
    none from gw2."""
    tgen = _tgen()
    gw1, gw2, h3 = tgen.gears["gw1"], tgen.gears["gw2"], tgen.gears["h3"]
    fdb_sticky(gw2, STRAY_MAC, "gw1")
    try:
        assert check_fdb_state(gw2, STRAY_MAC, "sticky") is None
        caps = [UnderlayCapture(gw1), UnderlayCapture(gw2)]
        send_frames(h3, "h3-eth0", STRAY_MAC, host_mac(h3), STRAY_ETHERTYPE, "00" * 46)
        seen = [[src for src, f in c.stop() if f[Ether].dst == STRAY_MAC] for c in caps]
    finally:
        fdb_clear(gw2, STRAY_MAC)
    at_gw1, at_gw2 = seen
    leaf3, from_gw2 = NODE_LO["leaf3"], NODE_LO["gw2"]
    assert at_gw2.count(leaf3) == 5, "gw2 got from the fabric: %s" % at_gw2
    assert at_gw1.count(leaf3) == 5, "gw1 got from the fabric: %s" % at_gw1
    assert from_gw2 not in at_gw1, "gw2 sent it back to the fabric: %s" % at_gw1


def garps_to_fabric(tgen, suppress):
    """The gratuitous ARPs for the set's IPv4 address that leave gw1's
    underlay port while its macvlan sends five, with neigh_suppress on
    vxlan0 at suppress."""
    gw1 = tgen.gears["gw1"]
    gw1.cmd_raises("bridge link set dev vxlan0 neigh_suppress %s" % suppress)
    vipx = "".join("%02x" % int(b) for b in vip(VNI).split("."))
    mac = VRRP_MAC4.replace(":", "")
    arp = "0001080006040001" + mac + vipx + "00" * 6 + vipx
    cap = UnderlayCapture(gw1)
    send_frames(gw1, VRRP_DEV4, "ff:ff:ff:ff:ff:ff", VRRP_MAC4, "0806", arp)
    frames = cap.stop()
    return [
        src
        for src, f in frames
        if ARP in f and f[ARP].psrc == vip(VNI) and f[ARP].pdst == vip(VNI)
    ]


def test_kernel_neigh_suppress_garp():
    """The master's gratuitous ARP reaches the fabric with neigh_suppress
    off on vxlan0, and does not with it on."""
    tgen = _tgen()
    gw1 = NODE_LO["gw1"]
    try:
        off = garps_to_fabric(tgen, "off")
        on = garps_to_fabric(tgen, "on")
    finally:
        tgen.gears["gw1"].cmd_raises("bridge link set dev vxlan0 neigh_suppress off")
    # head-end replication: one copy per remote VTEP
    assert off.count(gw1) == 10, "neigh_suppress off: %s" % off
    assert not on, "neigh_suppress on: %s" % on


def test_backup_takes_masters_route():
    """The backup gw2 installs the master's routes for the set's MACs as
    remote MACs toward gw1 and counts no refusal for them."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    for mac in (VRRP_MAC4, VRRP_MAC6):
        expect(check_remote_mac, gw2, mac, "gw1")
    state = receive_state(gw2, VNI)
    assert not state.get("device-mac", 0), "gw2 refused as device-mac: %s" % state


def check_backup_routes_nothing(tgen, state):
    """In FDB state of gw2 for the set's IPv4 MAC (one of several states),
    h2's requests to h4 are routed by gw1, none by gw2."""
    gw2 = tgen.gears["gw2"]
    for dev in (VRRP_DEV4, VRRP_DEV6):
        r = check_protodown(gw2, dev)
        assert r is None, r
    r = check_ingress(gw2, backup_ingress())
    assert r is None, r
    states = state if isinstance(state, tuple) else (state,)
    errors = [check_fdb_state(gw2, VRRP_MAC4, st) for st in states]
    assert None in errors, errors
    expect(ping, tgen.gears["h2"], H4)
    got = echo_routers(tgen, "h2", H4, "h4")
    by_master = got.get(unique_mac("gw1", ROUTED_VNI), 0)
    by_backup = got.get(unique_mac("gw2", ROUTED_VNI), 0)
    assert not by_backup, "the backup gw2 routed %d of 5 requests (%s): %s" % (
        by_backup,
        state,
        got,
    )
    assert by_master, "the master gw1 routed none (%s): %s" % (state, got)


def test_forwarding_only_via_master_no_entry():
    """The backup's entries for the set's IPv4 MAC deleted by hand: it
    routes nothing, whether or not zebra put the master's back already."""
    tgen = _tgen()
    fdb_clear(tgen.gears["gw2"], VRRP_MAC4)
    check_backup_routes_nothing(tgen, ("none", "sticky"))


def test_forwarding_only_via_master_self_local():
    """The operator's `self local` entry for the set's IPv4 MAC is on the
    backup when its zebra starts: zebra removes it, the backup routes
    nothing."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
    try:
        local_fdb(gw2, VRRP_MAC4, VNI)
        assert check_fdb_state(gw2, VRRP_MAC4, "local") is None
    finally:
        start_router_daemons(tgen, "gw2", ["zebra"])
    expect(check_master, tgen, "gw1", count=60)
    check_backup_routes_nothing(tgen, ("none", "sticky"))


def test_forwarding_only_via_master_sticky():
    """The backup has the set's IPv4 MAC sticky toward the master: it
    bridges h2's requests to gw1 and routes none."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    fdb_sticky(gw2, VRRP_MAC4, "gw1")
    try:
        check_backup_routes_nothing(tgen, "sticky")
    finally:
        fdb_clear(gw2, VRRP_MAC4)


#
# the local delivery of the set's MACs: zebra's filters and entries
#


def operator_filter():
    pref, proto, handle, mac = OPERATOR
    return (pref, proto, handle, mac, 0)


def check_ingress(node, want):
    got = ingress_filters(node)
    if got == sorted(want):
        return None
    return "%s %s ingress: %s, expected %s" % (node.name, SVI, got, sorted(want))


def backup_ingress():
    "gw2's SVI ingress as the backup: the operator's filter and zebra's two."
    return [operator_filter(), zebra_filter(VRRP_MAC4), zebra_filter(VRRP_MAC6)]


def qdiscs(node, dev=SVI):
    return [
        q["kind"] for q in json.loads(node.cmd_raises("tc -j qdisc show dev " + dev))
    ]


def test_delivery_beside_operator_filter():
    """gw2 had a clsact with the operator's filter before zebra started:
    zebra's two drop filters went into it, the operator's stays. gw1 had
    no clsact: zebra created one while it stood by, it stays while gw1
    serves, without zebra's filters."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    expect(check_ingress, gw2, backup_ingress())
    assert qdiscs(gw2).count("clsact") == 1, qdiscs(gw2)
    assert "clsact" in qdiscs(gw1), qdiscs(gw1)
    expect(check_ingress, gw1, [])


def test_reconcile_filter_deleted():
    "zebra's filter deleted by hand on the backup comes back."
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    gw2.cmd_raises(
        "tc filter del dev %s ingress pref %d protocol all handle 0x%x flower"
        % (SVI, DELIVERY_PREF, zebra_filter(VRRP_MAC4)[2])
    )
    expect(check_ingress, gw2, backup_ingress())
    expect(check_master, tgen, "gw1")


def test_reconcile_clsact_deleted():
    """The clsact deleted by hand on the backup: zebra creates it again with
    its filters (the operator's went with it and is added back by hand)."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    gw2.cmd_raises("tc qdisc del dev %s clsact" % SVI)
    try:
        expect(check_ingress, gw2, backup_ingress()[1:])
    finally:
        add_operator_filter(gw2)
    expect(check_ingress, gw2, backup_ingress())
    expect(check_master, tgen, "gw1")


def test_reconcile_zebra_filter_while_serving():
    """A drop filter in zebra's range at its preference on the master, for
    the set's MAC and for another one: zebra removes both, the master
    serves."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    for handle, mac in ((zebra_filter(VRRP_MAC4)[2], VRRP_MAC4), LEFTOVER[2:]):
        gw1.cmd_raises(
            "tc filter add dev %s ingress pref %d protocol all handle 0x%x flower "
            "dst_mac %s action drop" % (SVI, DELIVERY_PREF, handle, mac)
        )
    expect(check_ingress, gw1, [])
    expect(check_master, tgen, "gw1")


def test_backup_zebra_restart():
    """zebra restarts on the backup: the kernel keeps zebra's filters while
    it is down. A filter in zebra's range that no set wants, added while
    zebra is down, is removed once zebra is up again, zebra's own stay
    exactly once and the backup's devices are held again."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
    try:
        assert check_ingress(gw2, backup_ingress()) is None
        gw2.cmd_raises(
            "tc filter add dev %s ingress pref %d protocol all handle 0x%x flower "
            "dst_mac %s action drop" % (SVI, DELIVERY_PREF, LEFTOVER[2], LEFTOVER[3])
        )
    finally:
        start_router_daemons(tgen, "gw2", ["zebra"])
    expect(check_ingress, gw2, backup_ingress(), count=60)
    expect(check_master, tgen, "gw1", count=60)
    expect(check_held, gw2)


# a filter of another at zebra's preference, with another protocol
FOREIGN = (DELIVERY_PREF, "ip", 0x1, "02:00:00:00:99:04")


def check_refused(node):
    """zebra's filters are kept out by FOREIGN: the SVI has the operator's
    filter and FOREIGN, and advertise-detail of the set names the refusal."""
    pref, proto, handle, mac = FOREIGN
    r = check_ingress(node, [operator_filter(), (pref, proto, handle, mac, 0)])
    if r:
        return r
    detail = anycast_oper(node, VNI).get("advertise-detail", "")
    if "refused the drop filter" not in detail:
        return "%s: advertise-detail %r names no refused filter" % (node.name, detail)
    return None


def test_foreign_filter_at_zebras_preference():
    """A filter of another at zebra's preference with another protocol is on
    the backup's SVI when zebra starts: the kernel refuses zebra's filters,
    zebra leaves the foreign one and advertise-detail names the refusal.
    The foreign filter removed, zebra's go in."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    pref, proto, handle, mac = FOREIGN
    kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
    try:
        gw2.cmd_raises("tc filter del dev %s ingress pref %d" % (SVI, pref))
        gw2.cmd_raises(
            "tc filter add dev %s ingress pref %d protocol %s handle 0x%x flower "
            "dst_mac %s action pass" % (SVI, pref, proto, handle, mac)
        )
    finally:
        start_router_daemons(tgen, "gw2", ["zebra"])
    try:
        expect(check_refused, gw2, count=60)
    finally:
        gw2.cmd_raises("tc filter del dev %s ingress pref %d" % (SVI, pref))
    expect(check_ingress, gw2, backup_ingress())
    expect(check_master, tgen, "gw1", count=60)


def test_delivery_follows_master():
    """gw1 at a priority below gw2's: gw2 serves, its entries in and its
    filters out, gw1 stands by with zebra's filters and no entries. gw1
    back at its priority takes over again. The operator's filter on gw2
    stays through both."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    edit_ok(
        gw1,
        "merge",
        ROOT,
        gateway_services("gw1", sets=[vrrp_set({"priority": 50})]),
    )
    try:
        expect(check_master, tgen, "gw2", count=60)
        expect(check_ingress, gw2, [operator_filter()])
        expect(check_ingress, gw1, [zebra_filter(VRRP_MAC4), zebra_filter(VRRP_MAC6)])
    finally:
        edit_ok(
            gw1,
            "merge",
            ROOT,
            gateway_services("gw1", sets=[vrrp_set({"priority": PRIORITY["gw1"]})]),
        )
    expect(check_master, tgen, "gw1", count=60)
    expect(check_ingress, gw2, backup_ingress())
    expect(check_ingress, gw1, [])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
