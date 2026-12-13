#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Hosts behind the standby of a redundancy-mode external-vrrp set.

VNI 100 in mode 2 on both leaves, the anycast set gw (10.0.100.1 on the
macvlan gw100, 00:00:5e:00:01:01) with redundancy-mode external-vrrp. An
external program holds the address: leaf2 has it, leaf1 does not (the
standby). The operator adds no local FDB entry for the set's MAC on the
holder, the standby has one from before zebra started. VNI 200 in mode 2
with an all-active set routes to h2 behind leaf2.

zebra owns the local delivery of the set's MAC by the rule that decides
whether a node serves: the holder has the bridge's own entry and no drop
filter of zebra's, the standby has zebra's drop filter on the SVI's clsact
ingress (preference 16, handle 0x5e000101) and no entry, the operator's
removed. The device is not touched. The delivery follows the address
when it moves, a holder whose device is down does not serve, and a
standby without a device of the set's MAC has nothing to hold off.

h1 behind the standby leaf1 pings h2. A request that a leaf routes reaches
h2 with the MAC of that leaf's SVI vlan200 as source, so a capture on h2
names the leaves that routed it. The standby takes the holder's route for
the set's MAC (no refusal as a device MAC, a remote MAC toward leaf2) and
routes nothing: every request reaches h2 through the holder.

A standby whose zebra restarts while its SVI is down and the address
moves to it: the drop filter zebra finds at startup is kept until the SVI
is back, and then removed, as the node now serves.

A set on a bridge that is not VLAN-aware (br250 on leaf1, its own VXLAN
device for VNI 250 with PVID 250 on the port): the bridge's own entry of
the set's MAC has no VLAN, as the bridge looks up its entries.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_edge_common import (
    EchoCapture,
    NetlinkWatch,
    Pinger,
    check_kernel_neigh,
    delivery_handle,
    echo_by_mac,
    echo_duplicates,
    loss_window,
    HOSTS,
    LEAF_LO,
    LEAVES,
    ROOT,
    VMAC4,
    VPLS,
    add_macvlan,
    add_svi,
    addr,
    base_dataplane,
    bd,
    check_delivery,
    check_set_state,
    check_vteps,
    echo_routers,
    edit_ok,
    expect,
    host_ports,
    ingress_filters,
    irb_mode2,
    local_fdb,
    mode2_devices,
    ping,
    services,
    start,
    unique_ip,
    unique_mac,
    vip,
    vpls,
    zebra_filter,
    zebra_mac,
)
from irb_receive_common import receive_state

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

VNI = 100
ROUTED_VNI = 200
HOLDER, STANDBY = "leaf2", "leaf1"
EXTERNAL = {"redundancy-mode": "external-vrrp"}
H2 = HOSTS["h2"]["ip"]


def external_devices(leaf, vni):
    """SVI with the unique MAC and address, macvlan gw<vni> with the set's
    MAC, the address only on the holder. A local FDB entry for the set's
    MAC only on the standby."""
    name = leaf.name
    svi = add_svi(leaf, vni, unique_mac(name, vni))
    addr(leaf, svi, unique_ip(name, vni) + "/24")
    local_fdb(leaf, unique_mac(name, vni), vni)
    gw = add_macvlan(leaf, "gw%d" % vni, svi, VMAC4)
    if name == HOLDER:
        addr(leaf, gw, vip(vni) + "/32")
    else:
        local_fdb(leaf, VMAC4, vni)


def dataplane(leaf):
    base_dataplane(leaf)
    external_devices(leaf, VNI)
    mode2_devices(leaf, ROUTED_VNI)
    host_ports(leaf)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane)


MEASURED = {}


def teardown_module(_mod):
    tgen = get_topogen()
    if MEASURED:
        with open(os.path.join(tgen.logdir, "transition-steps.json"), "w") as f:
            json.dump(MEASURED, f, indent=1, sort_keys=True)
    tgen.stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def check_roles(tgen, holder=HOLDER, holder_state="advertised"):
    """The holder's set reads holder_state, the other's standby. The
    delivery of the set's MAC serves on the holder while advertised, on no
    other node."""
    for name in LEAVES:
        state = holder_state if name == holder else "standby"
        r = check_set_state(tgen.gears[name], VNI, state, "anycast", "gw")
        if r:
            return r
        serving = name == holder and holder_state == "advertised"
        r = check_delivery(tgen.gears[name], VMAC4, serving, VNI)
        if r:
            return r
        if holder_state == "advertised" and name != holder:
            r = check_remote_mac(tgen.gears[name], holder)
            if r:
                return r
    return None


def check_remote_mac(leaf, holder):
    m = zebra_mac(leaf, VNI, VMAC4)
    if not m or m.get("type") != "remote" or m.get("remoteVtep") != LEAF_LO[holder]:
        return "%s: %s is %s, expected remote toward %s" % (
            leaf.name,
            VMAC4,
            m,
            LEAF_LO[holder],
        )
    return None


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, (VNI, ROUTED_VNI), count=60)


def test_config():
    """Both leaves take the external-vrrp set on VNI 100 and the
    all-active set on VNI 200, leaf2 holds the address."""
    tgen = _tgen()
    for name in LEAVES:
        edit_ok(
            tgen.gears[name],
            "merge",
            ROOT,
            services(
                vpls(VNI, irb_mode2(name, VNI, **EXTERNAL)),
                vpls(ROUTED_VNI, irb_mode2(name, ROUTED_VNI)),
            ),
        )
    expect(check_roles, tgen)


def test_hosts_reach():
    "h1 behind the standby reaches h2 in the other subnet."
    tgen = _tgen()
    expect(ping, tgen.gears["h1"], H2)


def check_holder_route(leaf):
    """leaf counts no refusal of the holder's route as a device MAC and
    has the set's MAC as a remote MAC toward the holder."""
    refused = receive_state(leaf, VNI).get("device-mac", 0)
    if refused:
        return "%s: %d refusals as device-mac: %s" % (
            leaf.name,
            refused,
            receive_state(leaf, VNI),
        )
    return check_remote_mac(leaf, HOLDER)


def test_standby_takes_holders_route():
    "The standby installs the holder's route for the set's MAC."
    tgen = _tgen()
    expect(check_holder_route, tgen.gears[STANDBY])


def test_forwarding_only_via_holder():
    """h1's requests to h2 are routed by the holder leaf2, none by the
    standby leaf1."""
    tgen = _tgen()
    expect(ping, tgen.gears["h1"], H2)
    got = echo_routers(tgen, "h1", H2, "h2")
    by_holder = got.get(unique_mac(HOLDER, ROUTED_VNI), 0)
    by_standby = got.get(unique_mac(STANDBY, ROUTED_VNI), 0)
    assert not by_standby, "the standby %s routed %d of 5 requests: %s" % (
        STANDBY,
        by_standby,
        got,
    )
    assert by_holder, "the holder %s routed none: %s" % (HOLDER, got)


def move_address(tgen, frm, to):
    tgen.gears[frm].cmd_raises("ip addr del %s/32 dev gw%d" % (vip(VNI), VNI))
    tgen.gears[to].cmd_raises("ip addr add %s/32 dev gw%d" % (vip(VNI), VNI))


def test_address_moves():
    """The address moves to leaf1: leaf1 serves, its filter goes and its
    entry comes, leaf2 stands by with zebra's filter. Back to leaf2, the
    delivery follows."""
    tgen = _tgen()
    move_address(tgen, HOLDER, STANDBY)
    try:
        expect(check_roles, tgen, STANDBY)
    finally:
        move_address(tgen, STANDBY, HOLDER)
    expect(check_roles, tgen)


def test_holder_device_down():
    """The holder's device down with its address: the holder does not serve,
    zebra's filter is on its SVI. Up again, it serves."""
    tgen = _tgen()
    holder = tgen.gears[HOLDER]
    holder.cmd_raises("ip link set gw%d down" % VNI)
    try:
        expect(check_roles, tgen, HOLDER, "device-down")
    finally:
        holder.cmd_raises("ip link set gw%d up" % VNI)
    expect(check_roles, tgen)


def check_no_filter(leaf):
    filters = ingress_filters(leaf, "vlan%d" % VNI)
    if any(f[3] == VMAC4 for f in filters):
        return "%s: filters %s" % (leaf.name, filters)
    return None


def test_standby_without_device():
    """The standby without a device of the set's MAC: no filter of zebra's
    on its SVI. The device back, the filter is back."""
    tgen = _tgen()
    standby = tgen.gears[STANDBY]
    standby.cmd_raises("ip link del gw%d" % VNI)
    try:
        expect(check_no_filter, standby)
    finally:
        add_macvlan(standby, "gw%d" % VNI, "vlan%d" % VNI, VMAC4)
    expect(check_roles, tgen)


#
# through a move of the address
#

# zebra reacts to the address event: a margin for its event handling
MOVE_BOUND = 2.0


def moved_steps(watches, t0, frm, to):
    """The steps on both leaves after the address left frm at t0 and came
    to to: frm's filter in before its entry out, to's entry in before its
    filter out. Times relative to t0, in milliseconds."""
    svi = "vlan%d" % VNI
    handle = delivery_handle(VMAC4)
    w_frm, w_to = watches[frm], watches[to]
    rel = lambda t: None if t is None else round((t - t0) * 1000, 3)
    rec = {
        "leaving %s"
        % frm: {
            "filter in": rel(w_frm.first("filter", "new", svi, handle)),
            "entry out": rel(w_frm.first("fdb", "del", "bridge", VMAC4, VNI)),
        },
        "becoming %s"
        % to: {
            "entry in": rel(w_to.first("fdb", "new", "bridge", VMAC4, VNI)),
            "filter out": rel(w_to.first("filter", "del", svi, handle)),
        },
    }
    leaving, becoming = rec["leaving %s" % frm], rec["becoming %s" % to]
    assert None not in leaving.values(), "%s: %s, events %s" % (
        frm,
        rec,
        w_frm.events,
    )
    assert None not in becoming.values(), "%s: %s, events %s" % (
        to,
        rec,
        w_to.events,
    )
    assert leaving["filter in"] <= leaving["entry out"], rec
    assert becoming["entry in"] <= becoming["filter out"], rec
    return rec


def through_move(tgen, name, frm, to):
    """h1 pings h2 every 50 ms while the address moves from frm to to: h1's
    longest loss within MOVE_BOUND. Recorded, not asserted: the time from
    the move until the old holder's filter is in (the window in which it
    still routes a copy) and the requests that reached h2 twice."""
    expect(ping, tgen.gears["h1"], H2)
    watches = {name_: NetlinkWatch(tgen.gears[name_]) for name_ in LEAVES}
    cap = EchoCapture(tgen, "h2", H2)
    pinger = Pinger(tgen.gears["h1"], H2)
    try:
        t0 = time.monotonic()
        move_address(tgen, frm, to)
        expect(check_roles, tgen, to)
        expect(ping, tgen.gears["h1"], H2)
    finally:
        res = pinger.stop()
        requests = cap.stop()
        for w in watches.values():
            w.stop()
    loss = loss_window(res)
    rec = moved_steps(watches, t0, frm, to)
    rec["h1"] = loss
    rec["routed by"] = echo_by_mac(requests)
    rec["requests at h2 twice"] = len(echo_duplicates(requests))
    MEASURED[name] = rec
    logger.info("%s: %s", name, json.dumps(rec, sort_keys=True))
    assert loss["replied"], "%s: h1 got no reply: %s" % (name, loss)
    assert loss["window"] <= MOVE_BOUND, "%s: h1 lost %.2f s: %s" % (
        name,
        loss["window"],
        rec,
    )


def test_failover_loss_window():
    """The address moves to the standby leaf1 and back while h1 pings h2:
    h1's loss is within MOVE_BOUND each way, the leaving node's filter is
    in before its entry goes, the new holder's entry is in before its
    filter goes. The window until the old holder's filter is in is
    recorded in transition-steps.json."""
    tgen = _tgen()
    try:
        through_move(tgen, "address to leaf1", HOLDER, STANDBY)
    finally:
        through_move(tgen, "address back to leaf2", STANDBY, HOLDER)
    expect(check_roles, tgen)


def set_suppress(tgen, value):
    for name in LEAVES:
        tgen.gears[name].cmd_raises(
            "bridge link set dev vxlan0 neigh_suppress %s" % value
        )


def check_resolves(tgen, holder):
    """h1 forgets its gateway's neighbor entry and pings h2: it resolves the
    gateway to the set's MAC, and holder routes every request."""
    h1 = tgen.gears["h1"]
    h1.run("ip neigh flush dev h1-eth0")
    expect(ping, h1, H2)
    r = check_kernel_neigh(h1, "h1-eth0", vip(VNI), VMAC4)
    assert r is None, r
    got = echo_routers(tgen, "h1", H2, "h2")
    other = [n for n in LEAVES if n != holder][0]
    assert not got.get(unique_mac(other, ROUTED_VNI)), "%s routed: %s" % (other, got)
    assert got.get(unique_mac(holder, ROUTED_VNI)), "%s routed none: %s" % (
        holder,
        got,
    )


@pytest.mark.parametrize("suppress", ["off", "on"])
def test_new_master_resolves_for_hosts(suppress):
    """neigh_suppress at suppress on both VXLAN ports. The address moves to
    leaf1: h1 resolves the gateway again and reaches h2 through leaf1 only.
    Back to leaf2: through leaf2 only."""
    tgen = _tgen()
    set_suppress(tgen, suppress)
    try:
        move_address(tgen, HOLDER, STANDBY)
        try:
            expect(check_roles, tgen, STANDBY)
            check_resolves(tgen, STANDBY)
        finally:
            move_address(tgen, STANDBY, HOLDER)
        expect(check_roles, tgen)
        check_resolves(tgen, HOLDER)
    finally:
        set_suppress(tgen, "off")


def test_startup_filter_of_new_holder():
    """zebra stops on the standby, its SVI goes down and the address moves
    to it. zebra starts and applies its configuration while the SVI is
    down. The SVI up again: the node serves, the filter zebra found at
    startup is gone and the bridge's own entry is in."""
    tgen = _tgen()
    standby = tgen.gears[STANDBY]
    kill_router_daemons(tgen, STANDBY, ["zebra"], save_config=False)
    try:
        standby.cmd_raises("ip link set vlan%d down" % VNI)
        move_address(tgen, HOLDER, STANDBY)
    finally:
        start_router_daemons(tgen, STANDBY, ["zebra"])
    try:
        expect(check_set_state, standby, VNI, "not-bound", "anycast", "gw", count=60)
        standby.cmd_raises("ip link set vlan%d up" % VNI)
        expect(check_roles, tgen, STANDBY, count=30)
    finally:
        standby.cmd("ip link set vlan%d up" % VNI)
        move_address(tgen, STANDBY, HOLDER)
    expect(check_roles, tgen)


def test_reconcile_filter_deleted_on_standby():
    """zebra's filter deleted by hand on the standby comes back, and the
    standby still routes nothing."""
    tgen = _tgen()
    standby = tgen.gears[STANDBY]
    standby.cmd_raises(
        "tc filter del dev vlan%d ingress pref 16 protocol all handle 0x%x flower"
        % (VNI, delivery_handle(VMAC4))
    )
    expect(check_roles, tgen)
    test_forwarding_only_via_holder()


def test_operator_entry_while_standby():
    """The operator adds the bridge's `self local` entry for the set's MAC
    on the standby while zebra runs: zebra removes it, and the standby
    still routes nothing."""
    tgen = _tgen()
    standby = tgen.gears[STANDBY]
    local_fdb(standby, VMAC4, VNI)
    try:
        expect(check_roles, tgen, count=10)
        test_forwarding_only_via_holder()
    finally:
        standby.cmd("bridge fdb del %s dev bridge vlan %d self" % (VMAC4, VNI))
        standby.cmd_raises(
            "bridge fdb replace %s dev vxlan0 vlan %d master static sticky"
            % (VMAC4, VNI)
        )
        standby.cmd_raises(
            "bridge fdb replace %s dev vxlan0 dst %s src_vni %d self static"
            % (VMAC4, LEAF_LO[HOLDER], VNI)
        )


#
# a bridge that is not VLAN-aware
#

UNAWARE_VNI = 250
UNAWARE_BR = "br%d" % UNAWARE_VNI
UNAWARE_MAC = "00:00:5e:00:01:03"


def unaware_devices(leaf):
    """The bridge br250 without VLAN filtering, its own VXLAN device for
    VNI 250 with PVID 250 on the port, br250 as SVI in t10 with the unique
    MAC and address, the macvlan gw250 with the set's MAC and address."""
    vni = UNAWARE_VNI
    leaf.cmd_raises(
        "ip link add %s type bridge stp_state 0 vlan_filtering 0" % UNAWARE_BR
    )
    leaf.cmd_raises(
        "ip link set %s address %s" % (UNAWARE_BR, unique_mac(leaf.name, vni))
    )
    leaf.cmd_raises("ip link set %s addrgenmode none master t10" % UNAWARE_BR)
    leaf.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4790 local %s nolearning"
        % (vni, vni, LEAF_LO[leaf.name])
    )
    leaf.cmd_raises(
        "ip link set vxlan%d master %s addrgenmode none" % (vni, UNAWARE_BR)
    )
    leaf.cmd_raises("bridge vlan add vid %d dev vxlan%d pvid untagged" % (vni, vni))
    addr(leaf, UNAWARE_BR, unique_ip(leaf.name, vni) + "/24")
    leaf.cmd_raises("ip link set %s up" % UNAWARE_BR)
    leaf.cmd_raises("ip link set vxlan%d up" % vni)
    gw = add_macvlan(leaf, "gw%d" % vni, UNAWARE_BR, UNAWARE_MAC)
    addr(leaf, gw, vip(vni) + "/32")


def unaware_entries(leaf):
    """The VLANs (0: none) of the entries of the set's MAC in br250's
    forwarding database. Not the device's own unicast address list, which
    the bridge lists as "self" entries: the macvlan puts its MAC there.
    An entry added without a VLAN goes to every VLAN of the bridge as well."""
    out = json.loads(leaf.cmd_raises("bridge -j fdb show br %s" % UNAWARE_BR) or "[]")
    return sorted(
        (e.get("vlan") or 0)
        for e in out
        if e.get("mac") == UNAWARE_MAC and e.get("master") == UNAWARE_BR
    )


def check_unaware(leaf, serving):
    """Serving: the bridge's own entry of the set's MAC without a VLAN, as
    the bridge looks it up, and no drop filter of zebra's on br250. Not
    serving: zebra's filter and no entry of the bridge on any VLAN."""
    state = "advertised" if serving else "standby"
    r = check_set_state(leaf, UNAWARE_VNI, state, "anycast", "gw")
    if r:
        return r
    entries = unaware_entries(leaf)
    filters = [f for f in ingress_filters(leaf, UNAWARE_BR) if f[3] == UNAWARE_MAC]
    want_filters = [] if serving else [zebra_filter(UNAWARE_MAC)]
    if (
        (0 in entries) != serving
        or (entries and not serving)
        or filters != want_filters
    ):
        return "%s %s: entries on VLANs %s (expected %s), filters %s (expected %s)" % (
            leaf.name,
            UNAWARE_MAC,
            entries,
            "one without a VLAN" if serving else "none",
            filters,
            want_filters,
        )
    return None


def test_vlan_unaware_bridge():
    """An external-vrrp set on a bridge that is not VLAN-aware, whose VXLAN
    port has PVID 250: the bridge's own entry of the set's MAC carries no
    VLAN while the node serves, and the node that stops serving has the
    drop filter and no entry on any VLAN. Back to serving, the entry
    without a VLAN is back."""
    tgen = _tgen()
    leaf = tgen.gears[STANDBY]
    unaware_devices(leaf)
    irb = irb_mode2(STANDBY, UNAWARE_VNI, **dict(EXTERNAL, **{"auto-mac-id": 3}))
    try:
        edit_ok(leaf, "merge", ROOT, services(vpls(UNAWARE_VNI, irb)))
        expect(check_unaware, leaf, True)
        addr(leaf, "gw%d" % UNAWARE_VNI, vip(UNAWARE_VNI) + "/32", add=False)
        expect(check_unaware, leaf, False)
        addr(leaf, "gw%d" % UNAWARE_VNI, vip(UNAWARE_VNI) + "/32")
        expect(check_unaware, leaf, True)
    finally:
        edit_ok(leaf, "remove", VPLS.format(bd(UNAWARE_VNI)))
        leaf.cmd("ip link del gw%d" % UNAWARE_VNI)
        leaf.cmd("ip link del vxlan%d" % UNAWARE_VNI)
        leaf.cmd("ip link del %s" % UNAWARE_BR)
    expect(check_roles, tgen)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
