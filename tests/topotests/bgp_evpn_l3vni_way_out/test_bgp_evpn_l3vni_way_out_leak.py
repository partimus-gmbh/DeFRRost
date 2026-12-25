#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaked route with a downstream VNI leaves by the device of the tenant that
it names, and by none once that tenant is gone.

    leaf1-eth0 (10.0.0.1) --- s1 --- leaf2-eth0 (10.0.0.2)

The tenant red has the L3VNI 7000 on leaf1 and 5000 on leaf2, and each leaf
imports the other one's routes. On leaf1 the tenant blue, with the L3VNI
8000, has red's routes with their EVPN forwarding. Each tenant of leaf1 has a
single VXLAN device of its own: vxlan48 is red's, vxlan49 is blue's. The
neighbor and the router MAC of leaf2 belong to red, they are on vxlan48.

zebra keeps the routes of a bgpd that restarts gracefully, so blue's routes
are there while red's VRF goes and nobody withdraws them. Each case has a
topology of its own.
"""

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

RED = "vxlan48"
PREFIXES = ["10.2.0.1/32", "fd00:2::1/128"]
CONFIGS = {"leaf1": "leak", "leaf2": "svd"}


def red_tenant(leaf):
    num = wo.number(leaf)
    wo.tenant(leaf, "red")
    wo.run(
        leaf,
        f"ip address add 10.{num}.0.1/32 dev red",
        f"ip address add fd00:{num}::1/128 dev red nodad",
    )


def devices(leaf):
    red_tenant(leaf)
    wo.run(
        leaf,
        "sysctl -w net.ipv4.ip_forward=1",
        "sysctl -w net.ipv6.conf.all.forwarding=1",
    )
    wo.single_device(leaf, 48, 70, 7000 if leaf.name == "leaf1" else 5000, "red")
    if leaf.name == "leaf1":
        wo.tenant(leaf, "blue")
        wo.single_device(leaf, 49, 80, 8000, "blue", port=4790)


@pytest.fixture(name="tgen")
def fixture_tgen(request):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen({"s1": ("leaf1", "leaf2")}, request.module.__name__)
    tgen.start_topology()
    for leaf in tgen.routers().values():
        devices(leaf)
        leaf.load_frr_config(
            os.path.join(CWD, CONFIGS[leaf.name], leaf.name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    for leaf in tgen.routers().values():
        config_loads_ok(leaf)
    yield tgen
    tgen.stop_topology()


def has_a_way(leaf, vrf):
    "whether each route is active and in the kernel, by whatever device"
    return {p: all(way) for p, way in wo.ways_out(leaf, vrf, PREFIXES).items()}


def ready(leaf):
    "both tenants have the routes, and red's leave by red's device"
    want = {prefix: ([RED], [RED]) for prefix in PREFIXES}
    wo.soon(lambda: wo.ways_out(leaf, "red", PREFIXES), want, "red's own routes")
    wo.soon(
        lambda: has_a_way(leaf, "blue"),
        {prefix: True for prefix in PREFIXES},
        "blue has red's routes",
    )
    assert wo.instance(leaf, 8000) == ("Up", "vlan80"), "blue's L3VNI"


def test_leaked_routes_leave_by_the_named_device(tgen):
    "blue's routes leave by the device that has the neighbor, red's"
    leaf = tgen.gears["leaf1"]
    ready(leaf)
    assert "10.0.0.2" in wo.routers_on(leaf, RED), "leaf2 on red's device"
    wo.leave_by(leaf, "blue", PREFIXES, RED)


def test_named_vrf_goes_while_bgpd_restarts(tgen):
    """red's VRF goes and blue has its device still: blue's routes are kept and
    lead nowhere. They come back with red and bgpd."""
    leaf = tgen.gears["leaf1"]
    ready(leaf)
    wo.stop_bgpd(tgen)
    assert has_a_way(leaf, "blue") == {
        prefix: True for prefix in PREFIXES
    }, "zebra keeps blue's routes without bgpd"

    wo.run(leaf, "ip link del red")
    topotest.expect_within(
        lambda: wo.ways_out(leaf, "blue", PREFIXES),
        {prefix: ([], []) for prefix in PREFIXES},
        wo.FOLLOW,
        desc="blue's routes name a tenant that is gone",
    )

    red_tenant(leaf)
    wo.run(leaf, "ip link set vlan70 master red", "ip link set vlan70 up")
    wo.start_bgpd(tgen)
    ready(leaf)
