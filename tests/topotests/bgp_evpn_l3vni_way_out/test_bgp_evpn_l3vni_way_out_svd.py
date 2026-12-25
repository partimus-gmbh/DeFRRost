#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A route with a downstream VNI leaves by the single VXLAN device, whatever
VLAN and SVI its L3VNI has.

    leaf1-eth0 (10.0.0.1) --- s1 --- leaf2-eth0 (10.0.0.2)

The tenant red has the L3VNI 7000 on leaf1 and 5000 on leaf2, each on a
single VXLAN device, and each leaf imports the other one's routes. The VLAN
of leaf1's L3VNI changes while it runs.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import way_out as wo
from lib import topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

DEVICE = "vxlan48"
VNIS = {"leaf1": 7000, "leaf2": 5000}
PREFIXES = ["10.2.0.1/32", "fd00:2::1/128"]


def devices(leaf):
    num = wo.number(leaf)
    wo.tenant(leaf, "red")
    wo.run(
        leaf,
        f"ip address add 10.{num}.0.1/32 dev red",
        f"ip address add fd00:{num}::1/128 dev red nodad",
        "sysctl -w net.ipv4.ip_forward=1",
        "sysctl -w net.ipv6.conf.all.forwarding=1",
    )
    wo.single_device(leaf, 48, 70, VNIS[leaf.name], "red")


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen({"s1": ("leaf1", "leaf2")}, request.module.__name__)
    tgen.start_topology()
    for leaf in tgen.routers().values():
        devices(leaf)
        leaf.load_frr_config(
            os.path.join(CWD, "svd", leaf.name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    for leaf in tgen.routers().values():
        config_loads_ok(leaf)
    yield tgen
    tgen.stop_topology()


def forwards(leaf):
    want = {prefix: ([DEVICE], [DEVICE]) for prefix in PREFIXES}
    wo.soon(lambda: wo.ways_out(leaf, "red", PREFIXES), want, f"red leaves by {DEVICE}")
    for prefix in PREFIXES:
        wo.soon(lambda p=prefix: wo.reached(leaf, p), True, f"{prefix} answers")


@pytest.mark.parametrize("next_hop", ["10.0.0.2", "::ffff:10.0.0.2"])
def test_neighbor_of_the_device_is_deleted(tgen, next_hop):
    """somebody else deletes the neighbor that the next hops of all tenants are
    on the device: zebra writes it again, no route has to change for it"""
    leaf = tgen.gears["leaf1"]
    forwards(leaf)

    def neighbor():
        rows = json.loads(leaf.cmd_raises(f"ip -j neigh show dev {DEVICE} nud all"))
        for row in rows:
            if row["dst"] == next_hop:
                return row.get("lladdr"), row["state"]
        return None

    before = neighbor()
    assert before and before[1] == ["NOARP"], before
    wo.run(leaf, f"ip neigh del {next_hop} dev {DEVICE}")
    topotest.expect_within(neighbor, before, 10, wait=0.2)
    forwards(leaf)


def test_vlan_of_the_l3vni_changes(tgen):
    "the routes keep the single VXLAN device and forward by it"
    leaf = tgen.gears["leaf1"]
    forwards(leaf)
    wo.run(leaf, f"bridge vlan del vid 70 dev {DEVICE}", "ip link del vlan70")
    wo.vlan_of_vni(leaf, "br48", DEVICE, 71, VNIS[leaf.name])
    wo.svi(leaf, "vlan71", 71, link="br48")
    wo.soon(lambda: wo.instance(leaf, 7000), ("Up", "vlan71"), "the L3VNI on VLAN 71")
    forwards(leaf)
