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
standby). The operator adds no local FDB entry for the set's MAC. VNI 200
in mode 2 with an all-active set routes to h2 behind leaf2.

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
    check_set_state,
    check_vteps,
    echo_routers,
    edit_ok,
    expect,
    host_ports,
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
    MAC, the address only on the holder. No local FDB entry for the set's
    MAC."""
    name = leaf.name
    svi = add_svi(leaf, vni, unique_mac(name, vni))
    addr(leaf, svi, unique_ip(name, vni) + "/24")
    local_fdb(leaf, unique_mac(name, vni), vni)
    gw = add_macvlan(leaf, "gw%d" % vni, svi, VMAC4)
    if name == HOLDER:
        addr(leaf, gw, vip(vni) + "/32")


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


def check_roles(tgen):
    "The holder's set reads advertised, the standby's standby."
    for name in LEAVES:
        state = "advertised" if name == HOLDER else "standby"
        r = check_set_state(tgen.gears[name], VNI, state, "anycast", "gw")
        if r:
            return r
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
    m = zebra_mac(leaf, VNI, VMAC4)
    if not m or m.get("type") != "remote" or m.get("remoteVtep") != LEAF_LO[HOLDER]:
        return "%s: %s is %s, expected remote toward %s" % (
            leaf.name,
            VMAC4,
            m,
            LEAF_LO[HOLDER],
        )
    return None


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


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
