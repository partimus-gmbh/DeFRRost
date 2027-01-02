#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Hosts behind a gateway pair of a redundancy-mode vrrp set through a
failover, vrrpd on both gateways, gw1 at priority 150 (master), gw2 at 100
(backup). h1 behind gw1, h2 behind gw2 and h3 behind leaf3 use the set's
IPv4 address as their gateway to h4 behind leaf3 in the routed bridge
domain (VNI 200). A request a gateway routes reaches h4 with the MAC of
that gateway's SVI vlan200 as source.

- The loss window: every host pings h4 every 50 ms while vrrpd is killed
  on the master and while it comes back and takes over again. The longest
  run without a reply is bounded by the master down interval of the node
  that takes over plus two advertisement intervals, and no request reaches
  h4 twice: no moment exists in which both gateways route the same frame.
- The order of the kernel steps of each transition, from the netlink
  notifications of both gateways: the node becoming master puts the set's
  address on its device, then the bridge's own entry for the set's MAC in
  before zebra's drop filter goes, and clears protodown after; the node
  leaving master puts the filter in and the device protodown before the
  entry and the address go. The time between the steps is recorded
  (transition-steps.json in the log directory), not asserted. The same
  failover and failback with neighbor suppression on every VXLAN port:
  the same bounds.
- The new master resolves for the hosts: after a failover each host that
  forgets the gateway's neighbor entry resolves it to the set's MAC again
  and reaches h4 through the new master only, with neighbor suppression
  on the VXLAN ports off and on. The backup holds none of the set's
  addresses on its devices, so its bridge answers a host behind it from
  the master's route.
- The master that got the set's addresses from zebra has them with the
  length of the unique subnet that holds them, and routes to a host of
  that subnet from them.
- zebra restarts on the backup while h2 pings h4: no request is routed by
  the backup at any moment of the restart.
- The operator's `self local` entry for the set's MAC that appears on the
  backup while it does not serve: zebra removes it and the backup's hosts
  still reach h4 through the master; and the master's entry deleted by
  hand comes back.
- The set removed: the clsact zebra created stays, an operator's filter in
  it stays, zebra's filters go and the devices are given back.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen
from lib.topolog import logger

from vrrp_common import (
    GATEWAYS,
    HOSTS,
    NODE_LO,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VNI,
    VPLS,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MAC4,
    VRRP_MAC6,
    access_port,
    bd,
    check_delivery,
    check_held,
    check_master,
    check_protodown,
    check_role,
    check_vteps,
    delivery_handle,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    ingress_filters,
    local_fdb,
    node_dataplane,
    start,
    unique_mac,
    VLL,
    device_addrs,
    vip,
    vip6,
    vrrp_set,
    vrrpd_instance,
    vrrpd_router,
    zebra_filter,
)
from irb_edge_common import (
    EchoCapture,
    NetlinkWatch,
    Pinger,
    check_kernel_neigh,
    echo_by_mac,
    echo_duplicates,
    echo_routers,
    loss_window,
    ping,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
H4 = ROUTED_HOST["h4"]["ip"]
USERS = ("h1", "h2", "h3")
NODES = ("gw1", "gw2", "leaf3")
# the operator's filter on the SVI, at a preference before zebra's
OPERATOR = (1, "all", 0x1, "02:00:00:00:99:03")
STEPS = {}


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
    tgen = get_topogen()
    if STEPS:
        with open(os.path.join(tgen.logdir, "transition-steps.json"), "w") as f:
            json.dump(STEPS, f, indent=1, sort_keys=True)
    tgen.stop_topology()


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


def start_vrrpd(node):
    error = node.net.startRouterDaemons(["vrrpd"], replay_config=False)
    assert error == "", error


def check_reach(tgen, hosts=USERS):
    for h in hosts:
        r = ping(tgen.gears[h], H4)
        if r:
            return "%s: %s" % (h, r)
    return None


#
# the steps of a transition in the kernel
#


# the set's address of each device whose event marks the address step
STEP_ADDR = {VRRP_DEV4: vip(VNI), VRRP_DEV6: vip6(VNI)}


def addr_step(w, kind, dev):
    "The time of the first event of the set's address on dev, None if none."
    for ev in w.events:
        if ev[1:5] == ["addr", kind, w.ifindex[dev], STEP_ADDR[dev]]:
            return ev[0]
    return None


def becoming_steps(w, mac, dev):
    """(address in, entry in, filter out, protodown off) of the node
    becoming master, times from its NetlinkWatch."""
    addr = addr_step(w, "new", dev)
    entry = w.first("fdb", "new", "bridge", mac, VNI)
    out = w.first("filter", "del", SVI, delivery_handle(mac))
    up = w.first("link", dev, 0)
    return addr, entry, out, up


def leaving_steps(w, mac, dev):
    """(filter in, protodown on, entry out, address out) of the node
    leaving master. The entry goes out with a DEL of the bridge's own row,
    or with the row replaced by one without local state on another port."""
    filt = w.first("filter", "new", SVI, delivery_handle(mac))
    down = w.first("link", dev, 1)
    entry = w.entry_out(mac, VNI)
    addr = addr_step(w, "del", dev)
    return filt, down, entry, addr


def check_order(name, leaving, becoming, watches):
    """The order of the steps on both gateways for both MACs, recorded in
    STEPS[name]; the gap of each transition in milliseconds."""
    rec = {}
    for mac, dev in ((VRRP_MAC4, VRRP_DEV4), (VRRP_MAC6, VRRP_DEV6)):
        filt, down, out, aout = leaving_steps(watches[leaving], mac, dev)
        ain, entry, fout, up = becoming_steps(watches[becoming], mac, dev)
        rec[mac] = {
            "leaving %s"
            % leaving: {
                "filter in": filt,
                "protodown on": down,
                "entry out": out,
                "address out": aout,
                "gap ms": None
                if None in (filt, out)
                else round((out - filt) * 1000, 3),
            },
            "becoming %s"
            % becoming: {
                "address in": ain,
                "entry in": entry,
                "filter out": fout,
                "protodown off": up,
                "gap ms": None
                if None in (entry, fout)
                else round((fout - entry) * 1000, 3),
            },
        }
        assert None not in (
            filt,
            down,
            out,
            aout,
        ), "%s %s: leaving steps %s, events %s" % (
            leaving,
            mac,
            rec[mac],
            watches[leaving].events,
        )
        assert None not in (
            ain,
            entry,
            fout,
            up,
        ), "%s %s: becoming steps %s, events %s" % (
            becoming,
            mac,
            rec[mac],
            watches[becoming].events,
        )
        assert filt <= out and down <= out, "%s %s: entry out before held: %s" % (
            leaving,
            mac,
            rec[mac],
        )
        assert filt <= aout, "%s %s: address out before the filter: %s" % (
            leaving,
            mac,
            rec[mac],
        )
        assert ain <= entry <= fout <= up, "%s %s: out of order: %s" % (
            becoming,
            mac,
            rec[mac],
        )
    STEPS[name] = rec
    logger.info("transition %s: %s", name, json.dumps(rec, sort_keys=True))


def failover_bound(tgen, taking):
    """Seconds a failover to taking may cost the hosts: its master down
    interval and two advertisement intervals."""
    node = tgen.gears[taking]
    mdi = vrrpd_instance(node, "ipv4").get("masterDownInterval")
    adv = (vrrpd_router(node) or {}).get("advertisementInterval")
    assert mdi and adv, "%s: %s" % (taking, vrrpd_router(node))
    return (mdi + 2 * adv) / 1000.0


def through_transition(tgen, name, cause, settled, leaving, becoming, bound):
    """Every host pings h4 while cause() moves the master from leaving to
    becoming, until settled(tgen) holds: the longest loss of each host
    within bound seconds, no request at h4 twice, the steps in order on
    both gateways."""
    expect(check_reach, tgen)
    watches = {gw: NetlinkWatch(tgen.gears[gw]) for gw in GATEWAYS}
    cap = EchoCapture(tgen, "h4", H4)
    pingers = {h: Pinger(tgen.gears[h], H4) for h in USERS}
    try:
        cause()
        expect(settled, tgen, count=60)
        expect(check_reach, tgen)
    finally:
        results = {h: p.stop() for h, p in pingers.items()}
        requests = cap.stop()
        for w in watches.values():
            w.stop()
    losses = {h: loss_window(r) for h, r in results.items()}
    STEPS["%s loss" % name] = {
        "bound s": bound,
        "hosts": losses,
        "routed by": echo_by_mac(requests),
    }
    logger.info("transition %s: losses %s", name, losses)
    # no duplicate proves nothing without a request that came through
    assert requests, "%s: no request reached h4" % name
    dups = echo_duplicates(requests)
    assert not dups, "%s: requests at h4 twice: %s" % (name, dups)
    for h, loss in losses.items():
        assert loss["replied"], "%s: %s got no reply: %s" % (name, h, loss)
        assert loss["window"] <= bound, "%s: %s lost %.2f s, bound %.2f s: %s" % (
            name,
            h,
            loss["window"],
            bound,
            losses,
        )
    check_order(name, leaving, becoming, watches)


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
        set_priority(tgen, gw, PRIORITY[gw])
    expect(check_master, tgen, "gw1", count=60)
    expect(check_reach, tgen)


def gw2_serves_alone(tgen):
    """gw2 is master of both families and serves, gw1 without vrrpd holds
    its devices."""
    gw2 = tgen.gears["gw2"]
    r = check_role(gw2, "master")
    for mac in (VRRP_MAC4, VRRP_MAC6):
        r = r or check_delivery(gw2, mac, True)
    return r or check_held(tgen.gears["gw1"])


def failover(tgen, suffix=""):
    "vrrpd killed on the master gw1, gw2 takes over."
    gw1 = tgen.gears["gw1"]
    bound = failover_bound(tgen, "gw2")
    through_transition(
        tgen,
        "vrrpd killed on gw1" + suffix,
        lambda: gw1.net.killRouterDaemons(["vrrpd"]),
        gw2_serves_alone,
        "gw1",
        "gw2",
        bound,
    )


def failback(tgen, suffix=""):
    "vrrpd started again on gw1, it takes over by its priority."
    gw1 = tgen.gears["gw1"]
    # gw1 preempts once its own master down interval ran out
    bound = failover_bound(tgen, "gw2")
    through_transition(
        tgen,
        "vrrpd started on gw1" + suffix,
        lambda: start_vrrpd(gw1),
        lambda t: check_master(t, "gw1"),
        "gw2",
        "gw1",
        bound,
    )


def test_failover_loss_window():
    """vrrpd killed on the master gw1: no priority 0 goes out, gw2 takes
    over after its master down interval. Every host's loss is within that
    interval and two advertisement intervals, no request reaches h4 twice,
    gw1 holds before its entry and its addresses go, gw2's addresses are
    on its devices before its entry is in, and that before its filter
    goes."""
    failover(_tgen())


def test_failback_loss_window():
    """vrrpd started again on gw1: it takes over by its priority, with the
    same bounds and order the other way."""
    failback(_tgen())


def test_loss_window_with_suppression():
    """The failover and the failback with neighbor suppression on every
    VXLAN port: the same bounds and order."""
    tgen = _tgen()
    set_suppress(tgen, "on")
    try:
        failover(tgen, " with suppression")
        failback(tgen, " with suppression")
    finally:
        set_suppress(tgen, "off")


def set_suppress(tgen, value):
    for name in NODES:
        tgen.gears[name].cmd_raises(
            "bridge link set dev vxlan0 neigh_suppress %s" % value
        )


def check_resolves(tgen, master):
    """Each host forgets its gateway's neighbor entry and pings h4: it
    resolves the gateway to the set's MAC, and master routes every request
    it sends."""
    for h in USERS:
        host = tgen.gears[h]
        host.run("ip neigh flush dev %s-eth0" % h)
        expect(ping, host, H4)
        r = check_kernel_neigh(host, "%s-eth0" % h, vip(VNI), VRRP_MAC4)
        assert r is None, r
        got = echo_routers(tgen, h, H4, "h4")
        other = [gw for gw in GATEWAYS if gw != master][0]
        assert not got.get(unique_mac(other, ROUTED_VNI)), "%s: %s routed: %s" % (
            h,
            other,
            got,
        )
        assert got.get(unique_mac(master, ROUTED_VNI)), "%s: %s routed none: %s" % (
            h,
            master,
            got,
        )


@pytest.mark.parametrize("suppress", ["off", "on"])
def test_new_master_resolves_for_hosts(suppress):
    """neigh_suppress at suppress on the VXLAN port of every node. gw1 at a
    priority below gw2's: every host resolves the gateway again and reaches
    h4 through gw2 only. gw1 back at its priority: through gw1 only."""
    tgen = _tgen()
    set_suppress(tgen, suppress)
    try:
        set_priority(tgen, "gw1", 50)
        try:
            expect(check_master, tgen, "gw2", count=60)
            check_resolves(tgen, "gw2")
        finally:
            set_priority(tgen, "gw1", PRIORITY["gw1"])
            expect(check_master, tgen, "gw1", count=60)
        check_resolves(tgen, "gw1")
    finally:
        set_suppress(tgen, "off")


def test_added_addresses_have_subnet_length():
    """gw1 got the set's addresses back from zebra in the failovers above:
    the IPv4 address with the length of the unique subnet 10.0.100.0/24
    that holds it, the global IPv6 address with that of 2001:db8:100::/64,
    the link-local with that of the SVI's link-local. gw1 reaches h1 from
    the set's IPv4 address."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    expect(check_master, tgen, "gw1")
    got = {
        a: device_addrs(gw1, dev).get(a)
        for dev, a in (
            (VRRP_DEV4, vip(VNI)),
            (VRRP_DEV6, vip6(VNI)),
            (VRRP_DEV6, VLL),
        )
    }
    want = {vip(VNI): 24, vip6(VNI): 64, VLL: 64}
    assert got == want, "gw1: prefix lengths %s, expected %s" % (got, want)
    out = gw1.run(
        "ip vrf exec t10 ping -c 3 -i 0.2 -W 1 -I %s %s" % (vip(VNI), HOSTS["h1"]["ip"])
    )
    assert ", 0 received" not in out, "gw1: no reply from h1: %s" % out


def test_backup_zebra_restart_routes_nothing():
    """zebra killed and started again on the backup gw2 while h2 pings h4
    every 50 ms: no request reaches h4 routed by gw2, before, during or
    after the restart, and gw1 routes them."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    expect(check_master, tgen, "gw1", count=60)
    expect(check_reach, tgen, ("h2",))
    cap = EchoCapture(tgen, "h4", H4)
    pinger = Pinger(tgen.gears["h2"], H4)
    try:
        gw2.net.killRouterDaemons(["zebra"])
        error = gw2.net.startRouterDaemons(["zebra"])
        assert error == "", error
        expect(check_master, tgen, "gw1", count=60)
        expect(check_reach, tgen, ("h2",))
    finally:
        res = pinger.stop()
        requests = cap.stop()
    loss = loss_window(res)
    by = echo_by_mac(requests)
    STEPS["zebra restart on gw2"] = {"h2": loss, "routed by": by}
    logger.info("zebra restart on gw2: h2 %s, routed by %s", loss, by)
    assert not by.get(unique_mac("gw2", ROUTED_VNI)), "gw2 routed: %s" % by
    assert by.get(unique_mac("gw1", ROUTED_VNI)), "gw1 routed none: %s" % by
    expect(check_held, gw2)


def restore_remote(node, mac, master):
    """Put the master's remote entry for mac back on node by hand, as zebra
    installed it: the bridge's static sticky entry on vxlan0 and vxlan0's
    own toward the master."""
    node.cmd("bridge fdb del %s dev bridge vlan %d self" % (mac, VNI))
    node.cmd_raises(
        "bridge fdb replace %s dev vxlan0 vlan %d master static sticky" % (mac, VNI)
    )
    node.cmd_raises(
        "bridge fdb replace %s dev vxlan0 dst %s src_vni %d self static"
        % (mac, NODE_LO[master], VNI)
    )


def test_operator_entry_while_not_serving():
    """The operator adds the bridge's `self local` entry for the set's IPv4
    MAC on the backup gw2 while zebra runs: zebra removes it, gw2's filter
    stays, h2 reaches h4 through gw1 and gw2 routes nothing."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    local_fdb(gw2, VRRP_MAC4, VNI)
    try:
        expect(check_delivery, gw2, VRRP_MAC4, False, count=10)
        expect(check_master, tgen, "gw1")
        expect(ping, tgen.gears["h2"], H4, count=10)
        got = echo_routers(tgen, "h2", H4, "h4")
        assert not got.get(unique_mac("gw2", ROUTED_VNI)), "gw2 routed: %s" % got
        assert got.get(unique_mac("gw1", ROUTED_VNI)), "gw1 routed none: %s" % got
    finally:
        restore_remote(gw2, VRRP_MAC4, "gw1")


def test_operator_entry_removed_while_serving():
    """The operator deletes the bridge's own entry for the set's IPv4 MAC
    on the master gw1: zebra puts it back, h1 reaches h4 through gw1."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    gw1.cmd_raises("bridge fdb del %s dev bridge vlan %d self" % (VRRP_MAC4, VNI))
    try:
        expect(check_delivery, gw1, VRRP_MAC4, True, count=10)
        expect(check_master, tgen, "gw1")
        expect(check_reach, tgen, ("h1",))
    finally:
        local_fdb(gw1, VRRP_MAC4, VNI)


def qdiscs(node, dev=SVI):
    return [
        q["kind"] for q in json.loads(node.cmd_raises("tc -j qdisc show dev " + dev))
    ]


def operator_filter():
    pref, proto, handle, mac = OPERATOR
    return (pref, proto, handle, mac, 0)


def check_removed(node):
    """The set is gone from node: its devices are not protodown, no entry
    of the bridge for the set's MACs in the set's VLAN (the kernel keeps
    one without VLAN for a macvlan that is up), the clsact is there and
    holds the operator's filter only."""
    for dev in (VRRP_DEV4, VRRP_DEV6):
        r = check_protodown(node, dev, down=False)
        if r:
            return r
    for mac in (VRRP_MAC4, VRRP_MAC6):
        entries = [
            e
            for e in json.loads(node.cmd_raises("bridge -j fdb show br bridge"))
            if e.get("mac") == mac
            and e.get("ifname") == "bridge"
            and e.get("vlan") == VNI
        ]
        if entries:
            return "%s: entries of %s: %s" % (node.name, mac, entries)
    if "clsact" not in qdiscs(node):
        return "%s: no clsact on %s: %s" % (node.name, SVI, qdiscs(node))
    got = ingress_filters(node)
    if got != [operator_filter()]:
        return "%s %s ingress: %s, expected %s" % (
            node.name,
            SVI,
            got,
            [operator_filter()],
        )
    return None


def test_set_removed_keeps_clsact_and_foreign_filter():
    """The operator's filter at another preference in the clsact zebra
    created on each gateway. The set removed on both: zebra's filters go,
    the operator's stays, the clsact stays, the devices are given back. The
    set back: gw1 serves, gw2's filters are in beside the operator's."""
    tgen = _tgen()
    pref, proto, handle, mac = OPERATOR
    for gw in GATEWAYS:
        assert "clsact" in qdiscs(tgen.gears[gw]), qdiscs(tgen.gears[gw])
        tgen.gears[gw].cmd_raises(
            "tc filter add dev %s ingress pref %d protocol %s handle 0x%x flower "
            "dst_mac %s action pass" % (SVI, pref, proto, handle, mac)
        )
    try:
        for gw in GATEWAYS:
            edit_ok(
                tgen.gears[gw],
                "remove",
                VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']",
            )
        for gw in GATEWAYS:
            expect(check_removed, tgen.gears[gw])
        for gw in GATEWAYS:
            set_priority(tgen, gw, PRIORITY[gw])
        expect(check_master, tgen, "gw1", count=60)
        got = ingress_filters(tgen.gears["gw2"])
        want = sorted(
            [operator_filter(), zebra_filter(VRRP_MAC4), zebra_filter(VRRP_MAC6)]
        )
        assert got == want, "gw2 ingress %s, expected %s" % (got, want)
    finally:
        for gw in GATEWAYS:
            tgen.gears[gw].cmd(
                "tc filter del dev %s ingress pref %d" % (SVI, OPERATOR[0])
            )
    expect(check_master, tgen, "gw1")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
