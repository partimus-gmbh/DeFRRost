#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A node without a router ID, and tunnels without a local address, whose
endpoint is the router ID, seen in r1's table and at the peer r2.

r1 writes no router-id, and no interface of it has an IPv4 address when it
starts: the session with r2 is one over IPv6. The tenant RED has its L3VNI
4001, a connected subnet and the bridge domains bd100, bd200 and bd300,
the tenant BLUE its L3VNI 4002 and a subnet. vxlan100 has the local address
192.0.2.1, the other VXLAN devices have none. bd300 and BLUE have configured
RDs, the RDs of all others are automatic. hostbond1 is a segment in bd100:

- without a router ID nothing is in r1's table under an automatic RD, the
  segment's routes included, and only the routes under the configured RDs
  name the endpoint 0.0.0.0 (no session is up without a router ID);
- lo gets 10.0.0.1: all of it is there and at r2, the endpoint of the
  devices without a local address is 10.0.0.1;
- the session down, lo gets 10.0.0.7 in place of 10.0.0.1: the endpoint
  follows and nothing is left under 10.0.0.1;
- vxlan100 is made again without a local address: the segment, whose originator
  it was, goes with the router ID too.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen
from rd_numbers_lib import (
    add_segment,
    add_subnet,
    add_vni,
    add_vrf,
    esi,
    expect,
    has_rd,
    no_rd_of,
    r2_session,
    rds_by_kind,
    segment_under,
    session,
    show,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LINK = {"r1": "fd00:1::1", "r2": "fd00:1::2"}
VTEP = "192.0.2.1"
# what names the router ID, by the RD of its routes: the multicast route of a
# bridge domain, the IP prefix route of an IP-VRF
ENDPOINTS = {
    "bridge domain, automatic RD": "%s:200",
    "bridge domain, configured RD": "65000:300",
    "IP-VRF, configured RD": "65000:4002",
    "IP-VRF, automatic RD": "%s:4001",
}


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_switch("s-port1").add_link(tgen.gears["r1"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2.cmd_raises("ip addr add 10.0.0.2/32 dev lo")
    add_vrf(r1, "RED", 10)
    add_vrf(r1, "BLUE", 20)
    add_vni(r1, 100, "RED", VTEP)
    add_vni(r1, 200, "RED")
    add_vni(r1, 300, "RED")
    add_vni(r1, 4001, "RED")
    add_vni(r1, 4002, "BLUE")
    add_subnet(r1, "red1", "RED", "10.10.1.1/24")
    add_subnet(r1, "blue1", "BLUE", "10.10.2.1/24")
    add_segment(r1, 1, "br100")
    for router in (r1, r2):
        router.load_frr_config(
            os.path.join(CWD, "router_id", router.name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def known_to_bgpd(r1, vnis):
    "A check: zebra told bgpd of all of vnis."

    def check():
        out = show(r1, "show bgp l2vpn evpn vni json") or {}
        missing = [
            vni for vni in vnis if out.get(str(vni), {}).get("inKernel") != "True"
        ]
        return "VNIs %s of %s" % (missing, out) if missing else None

    return check


def endpoints(router):
    """The endpoints r1's routes name in router's table: of each multicast
    route the originator, of each IP prefix route the next hop, by RD. None
    where bgpd did not answer."""
    out = show(router, "show bgp l2vpn evpn route detail json")
    if not isinstance(out, dict):
        return None
    found = {}
    for rd, routes in out.items():
        if not isinstance(routes, dict) or rd.startswith("10.0.0.2:"):
            continue
        for route, entry in routes.items():
            parts = route.strip("[]").split("]:[")
            if parts[0] == "3":
                found.setdefault(rd, set()).add(parts[-1])
            elif parts[0] == "5" and isinstance(entry, dict):
                for paths in entry.get("paths", []):
                    for path in paths:
                        hops = [hop.get("ip") for hop in path.get("nexthops", [])]
                        found.setdefault(rd, set()).update(hops)
    return {rd: sorted(got) for rd, got in found.items()}


def follow(router, what, address):
    "A check: the routes of what in router's table are there and name address."
    rd = ENDPOINTS[what].replace("%s", address)

    def check():
        got = endpoints(router)
        if got is None:
            return "no answer of %s's bgpd" % router.name
        return None if got.get(rd) == [address] else got

    return check


def segment_from(router, address):
    """A check: router's table has one ES route of hostbond1, with address as the
    originator and as the next hop."""

    def check():
        out = show(router, "show bgp l2vpn evpn route detail json")
        found = []
        for routes in (out or {}).values():
            for route, entry in routes.items() if isinstance(routes, dict) else ():
                parts = route.strip("[]").split("]:[")
                if parts[0] != "4" or esi(1) not in parts:
                    continue
                for path in sum(entry.get("paths", []), []):
                    hops = [hop.get("ip") for hop in path.get("nexthops", [])]
                    found.append([parts[-1]] + hops)
        return None if found == [[address, address]] else found or "no route"

    return check


def used(r1):
    out = show(r1, "show bgp vrfs default json") or {}
    return out.get("default", {}).get("routerId")


def test_no_automatic_rd_without_a_router_id(tgen):
    """bgpd has every VNI of zebra and no router ID: no route in its table is
    under 0.0.0.0:<number>."""
    r1 = tgen.gears["r1"]
    expect(known_to_bgpd(r1, (100, 200, 300, 4001, 4002)), "zebra's VNIs", count=90)
    assert used(r1) == "0.0.0.0", "bgpd has the router ID %s" % used(r1)
    got = rds_by_kind(r1)
    assert got is not None, "no answer of r1's bgpd"
    expect(no_rd_of(r1, "0.0.0.0"), "routes without a router ID", count=5)


def test_unknown_endpoint_under_the_configured_rds_alone(tgen):
    """The routes under the configured RDs of bd300 and BLUE name the
    endpoint 0.0.0.0, no other route does."""
    got = endpoints(tgen.gears["r1"])
    assert got is not None, "no answer of r1's bgpd"
    unknown = sorted(rd for rd, hops in got.items() if "0.0.0.0" in hops)
    want = ["65000:300", "65000:4002"]
    assert unknown == want, "the endpoint 0.0.0.0 under %s, not %s" % (unknown, want)


def test_first_router_id(tgen):
    """lo gets 10.0.0.1: the routes with a tunnel address of their own are at
    r2 under it, those of the segment too."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip addr add 10.0.0.1/32 dev lo")
    expect(lambda: None if used(r1) == "10.0.0.1" else used(r1), "the router ID")
    expect(session(r2, LINK["r1"]), "no session", count=90)
    expect(has_rd(r2, "imet", "10.0.0.1:100"), "bd100")
    expect(has_rd(r2, "prefix 10.10.1.0", "10.0.0.1:4001"), "RED")
    expect(segment_under(r2, 1), "hostbond1")
    for router in (r1, r2):
        expect(no_rd_of(router, "0.0.0.0"), "left at %s" % router.name, count=20)


@pytest.mark.parametrize("what", list(ENDPOINTS))
def test_endpoint_is_the_first_router_id(tgen, what):
    "The endpoint of the tunnels without a local address is 10.0.0.1."
    for name in ("r2", "r1"):
        router = tgen.gears[name]
        expect(follow(router, what, "10.0.0.1"), "%s at %s" % (what, name), count=20)


def router_id_moves(r1, r2, old, new):
    """The session down, new in place of old on lo: bgpd takes it at once. Then
    the session is up again."""
    edits_ok(r2, [r2_session(r2, LINK["r1"], False)])
    expect(session(r1, LINK["r2"], up=False), "r1's session stays up")
    r1.cmd_raises("ip addr add %s/32 dev lo" % new)
    r1.cmd_raises("ip addr del %s/32 dev lo" % old)
    expect(lambda: None if used(r1) == new else used(r1), "the router ID")
    edits_ok(r2, [r2_session(r2, LINK["r1"], True)])
    expect(session(r2, LINK["r1"]), "no session", count=90)


def test_router_id_changed_without_a_session(tgen):
    """The session down, 10.0.0.7 in place of 10.0.0.1 on lo: bgpd takes it at
    once. Nothing is left under 10.0.0.1."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    router_id_moves(r1, r2, "10.0.0.1", "10.0.0.7")
    expect(has_rd(r2, "imet", "10.0.0.7:100"), "bd100")
    expect(has_rd(r2, "prefix 10.10.1.0", "10.0.0.7:4001"), "RED")
    expect(segment_under(r2, 1), "hostbond1")
    for router in (r1, r2):
        expect(no_rd_of(router, "10.0.0.1"), "left at %s" % router.name, count=20)


@pytest.mark.parametrize("what", list(ENDPOINTS))
def test_endpoint_follows_the_router_id(tgen, what):
    "The endpoint of the tunnels without a local address is 10.0.0.7."
    for name in ("r2", "r1"):
        router = tgen.gears[name]
        expect(follow(router, what, "10.0.0.7"), "%s at %s" % (what, name), count=20)


def test_segment_without_a_local_address(tgen):
    """No VXLAN device of r1 has a local address any more: the segment stays, and
    its routes are from the router ID, also when that is another one."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(segment_from(r2, VTEP), "with vxlan100's address")
    r1.cmd_raises("ip link del vxlan100")
    r1.cmd_raises("ip link add vxlan100 type vxlan id 100 dstport 4789 nolearning")
    r1.cmd_raises("ip link set vxlan100 master br100 addrgenmode none")
    r1.cmd_raises("ip link set vxlan100 up")
    for router in (r1, r2):
        expect(segment_from(router, "10.0.0.7"), "at %s" % router.name, count=20)
    router_id_moves(r1, r2, "10.0.0.7", "10.0.0.3")
    for router in (r1, r2):
        expect(segment_from(router, "10.0.0.3"), "at %s" % router.name, count=20)
        expect(no_rd_of(router, "10.0.0.7"), "left at %s" % router.name, count=20)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
