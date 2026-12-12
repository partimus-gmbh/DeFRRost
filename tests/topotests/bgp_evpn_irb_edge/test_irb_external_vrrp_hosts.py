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
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

from lib import topotest
from lib.topogen import get_topogen

from irb_edge_common import (
    HOSTS,
    LEAF_LO,
    LEAVES,
    ROOT,
    VMAC4,
    add_macvlan,
    add_svi,
    addr,
    base_dataplane,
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


def teardown_module(_mod):
    get_topogen().stop_topology()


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


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
