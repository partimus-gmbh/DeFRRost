#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The routes of a tenant leave by the routed interface its L3VNI has now.

The routed interface of a running L3VNI is replaced in the ways an operator
does it. The routes that BGP installed before follow: an IP prefix route, the
route of a multihomed host by its next-hop group, a route behind that host by
its gateway IP, a route another VRF has leaked. The topology is in way_out.py.
"""

import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import way_out as wo
from lib import topotest
from lib.topolog import logger
from way_out import FILTERED, FOLLOW, GATEWAY, HOST, OWN, PREFIX, VLAN, WAYS

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
    pytest.mark.fpm,
    pytest.mark.mgmtd,
    pytest.mark.staticd,
]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = wo.start(request.module.__name__)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="leaf")
def fixture_leaf(tgen):
    return tgen.gears["leaf1"]


@pytest.mark.parametrize("way", WAYS)
def test_routes_follow(tgen, leaf, way):
    "every route of the tenant leaves by the new SVI, for zebra and the kernel"
    before, change, after = WAYS[way]
    wo.layout(tgen, before)
    change(leaf)
    wo.soon(lambda: wo.instance(leaf), ("Up", after), "the L3VNI has its new SVI")
    wo.leave_by(leaf, "red", PREFIX[4] + PREFIX[6], after)


def answers(leaf, prefixes, limit):
    topotest.expect_within(
        lambda: {prefix: wo.reached(leaf, prefix) for prefix in prefixes},
        {prefix: True for prefix in prefixes},
        limit,
        desc="the remote hosts of red answer",
    )


@pytest.mark.parametrize("way", FILTERED)
def test_tenant_reaches_the_other_leaves(tgen, leaf, way):
    "the remote hosts answer once the new SVI is there"
    before, change, after = WAYS[way]
    wo.layout(tgen, before)
    change(leaf)
    wo.soon(lambda: wo.instance(leaf), ("Up", after), "the L3VNI has its new SVI")
    answers(leaf, PREFIX[4] + PREFIX[6] + HOST[4] + HOST[6], 30)


@pytest.mark.parametrize("way", FILTERED)
def test_old_svi_leaves_the_vrf(tgen, leaf, way):
    """The bridge leaves the VRF once the new SVI is there. The kernel takes it
    down and up for that, and the SVI on it as well."""
    before, change, after = WAYS[way]
    wo.layout(tgen, before)
    change(leaf)
    wo.soon(lambda: wo.instance(leaf), ("Up", after), "the L3VNI has its new SVI")
    wo.run(leaf, "ip link set br5000 nomaster")
    wo.converged(tgen, after)


@pytest.mark.parametrize("version", [4, 6])
def test_route_that_comes_while_the_l3vni_is_down(tgen, leaf, version):
    "a route of the other leaf that comes before the new SVI is used with it"
    other = tgen.gears["leaf2"]
    prefix, opts = {4: ("10.22.0.1/32", ""), 6: ("fd00:22::1/128", " nodad")}[version]
    wo.layout(tgen, OWN)
    wo.filtering(leaf, 1)
    wo.soon(lambda: wo.instance(leaf)[0], "Down", "the L3VNI with filtering and no SVI")
    wo.run(other, f"ip address add {prefix} dev red{opts}")
    try:
        # bgpd has it, and gives it to zebra once the L3VNI is up
        wo.soon(lambda: wo.evpn_prefix(leaf, prefix), True, f"{prefix} is in EVPN")
        wo.run(leaf, "bridge vlan add vid 1 dev br5000 self")
        wo.svi(leaf, "br5000.1", 1)
        wo.soon(lambda: wo.instance(leaf), ("Up", "br5000.1"), "the L3VNI has its SVI")
        wo.leave_by(leaf, "red", [prefix], "br5000.1")
    finally:
        wo.run(other, f"ip address del {prefix} dev red")


@pytest.mark.parametrize("version", [4, 6])
def test_segment_group_follows(tgen, leaf, version):
    "each member of the segment's next-hop group leaves by the new SVI"
    wo.layout(tgen, OWN)
    wo.port_vlan(leaf, 500)
    wo.converged(tgen, OWN)
    route = wo.zebra_route(leaf, "red", HOST[version][0])
    assert route.get("receivedNexthopGroupId"), f"no group of BGP: {route}"
    assert len(route["nexthops"]) == 2, f"not a member for each leaf: {route}"
    wo.filtering(leaf, 1)
    wo.soon(lambda: wo.instance(leaf)[0], "Down", "the L3VNI with filtering and no SVI")
    wo.svi(leaf, VLAN, 500)
    wo.soon(lambda: wo.instance(leaf), ("Up", VLAN), "the L3VNI has its new SVI")
    wo.leave_by(leaf, "red", HOST[version], VLAN)
    # the L3VNI ended and started for bgpd, its group can have another number
    after = wo.zebra_route(leaf, "red", HOST[version][0])
    assert after.get("receivedNexthopGroupId"), f"no group of BGP: {after}"
    assert len(after["nexthops"]) == 2, f"not a member for each leaf: {after}"


@pytest.mark.parametrize("version", [4, 6])
def test_no_svi_no_way_out(tgen, leaf, version):
    "filtering is switched on and no SVI is made: not active, and the show says why"
    wo.layout(tgen, OWN)
    wo.filtering(leaf, 1)
    wo.soon(lambda: wo.instance(leaf)[0], "Down", "the L3VNI with filtering and no SVI")
    prefix = PREFIX[version][0]
    logger.info("%s answers without an SVI: %s", prefix, wo.reached(leaf, prefix))
    wo.soon(
        lambda: wo.zebra_devices(leaf, "red", prefix), [], f"{prefix} is not active", 15
    )
    assert wo.kernel_devices(leaf, "red", prefix) == []


def test_svi_away_and_back(tgen, leaf):
    "without the SVI no route is in the kernel, with the same name again all are"
    wo.layout(tgen, VLAN)
    prefixes = PREFIX[4] + PREFIX[6] + HOST[4] + HOST[6]
    wo.run(leaf, f"ip link del {VLAN}")
    wo.soon(
        lambda: wo.ways_out(leaf, "red", prefixes),
        {prefix: ([], []) for prefix in prefixes},
        "no route has a way out",
    )
    wo.svi(leaf, VLAN, 500)
    wo.converged(tgen, VLAN)


@pytest.mark.parametrize("way", ["filter_with_prepared_vlans", "deleted_and_made"])
def test_leaked_routes_follow(tgen, leaf, way):
    "blue's copies of red's routes leave by red's new SVI"
    before, change, after = WAYS[way]
    wo.layout(tgen, before)
    change(leaf)
    wo.soon(lambda: wo.instance(leaf), ("Up", after), "the L3VNI has its new SVI")
    wo.leave_by(leaf, "blue", PREFIX[4] + PREFIX[6], after)


@pytest.mark.parametrize("way", ["filter_with_prepared_vlans", "deleted_and_made"])
def test_gateway_routes_follow(tgen, leaf, way):
    "a route by the gateway IP of a remote host, and how long it takes"
    before, change, after = WAYS[way]
    wo.layout(tgen, before)
    change(leaf)
    begin = time.monotonic()
    wo.leave_by(leaf, "red", HOST[4] + HOST[6], after)
    wo.leave_by(leaf, "red", GATEWAY[4] + GATEWAY[6], after)
    logger.info("%s: the gateway routes took %.1f s", way, time.monotonic() - begin)


def fpm_hop(leaf, prefix):
    "interface index of the last route message of the prefix the FPM got"
    with open(wo.fpm_log(leaf), encoding="utf-8") as log:
        messages = re.findall(
            r"^\[[^\]]*\] ((?:New|Del) route {}, .*?)(?=^\[|\Z)".format(
                re.escape(prefix)
            ),
            log.read(),
            re.MULTILINE | re.DOTALL,
        )
    if not messages or not messages[-1].startswith("New"):
        return None
    found = re.findall(r" via interface (\d+)", messages[-1])
    return [int(index) for index in found]


@pytest.mark.parametrize("version", [4, 6])
def test_fpm_gets_the_new_interface(tgen, leaf, version):
    "the FPM is told the new interface of the route"
    prefix = PREFIX[version][0]
    wo.layout(tgen, OWN)
    wo.soon(
        lambda: fpm_hop(leaf, prefix),
        [wo.ifindex(leaf, OWN)],
        "the FPM has the old SVI",
    )
    WAYS["filter_with_prepared_vlans"][1](leaf)
    wo.soon(lambda: wo.instance(leaf), ("Up", VLAN), "the L3VNI has its new SVI")
    topotest.expect_within(
        lambda: fpm_hop(leaf, prefix),
        [wo.ifindex(leaf, VLAN)],
        FOLLOW,
        desc="the FPM has the new SVI",
    )
