#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The numbers of the route distinguishers (router-id:number) of a node, where
the configuration and the Ethernet segments want the same one, seen at the
peer r2. A segment has an RD with a number of its own for its ES route and
its EAD per ES routes. The configuration has the first claim on every number:

- a bridge domain or an IP-VRF is given the number of a segment, by its rd
  auto-index, by a configured RD, by its VNI: it sends its routes, and the
  segment sends its own under another number;
- bgpd starts again and the segments come in another order: each has the RD
  it had;
- two bridge domains exchange their numbers in one commit;
- the router ID and the number of EVIs per EAD per ES route change in one
  commit; the domain leaves the instance and comes back, the router ID
  changed meanwhile; EVPN is off while it changes: nothing is left under an
  RD of the old router ID;
- zebra tells another router ID while a session is up: it waits for the end
  of the session. Then a configured RD has the number of a segment.

r1 has the tenant RED: its L3VNI 4001, a connected subnet of RED, the
bridge domains bd100, bd200 and bd300. The segments hostbond1 and hostbond2
are ports in all three.

The tests run in order and each leaves the configuration of
numbers/r1/frr.conf.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn_segment import carry_vni
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen
from rd_numbers_lib import (
    BGP,
    SERVICES,
    add_segment,
    add_subnet,
    add_vni,
    add_vrf,
    bd_rd,
    del_vni,
    domain,
    esi,
    expect,
    fragment_rds,
    fragment_starts,
    has_rd,
    ipvrf_rd,
    no_rd_of,
    r2_session,
    rd_index,
    rd_ipv4,
    rds_by_kind,
    router_id,
    segment_of,
    segment_under,
    session,
    show,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

VNIS = (100, 200, 300)
VTEP = "10.0.0.1"
R1, R2 = "192.168.1.1", "192.168.1.2"
RED_NET = "prefix 10.10.1.0"


def build_topo(tgen):
    "r1 and r2 on s1, the ports r1-eth1 and r1-eth2 of the segments."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    for number in (1, 2):
        tgen.add_switch("s-port%d" % number).add_link(tgen.gears["r1"])


def segment_in_all_vlans(r1, number):
    add_segment(r1, number, "br0")
    for vni in VNIS:
        r1.cmd_raises("bridge vlan add vid %d dev hostbond%d" % (vni, number))


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip addr add %s/32 dev lo" % VTEP)
    r2.cmd_raises("ip addr add 10.0.0.2/32 dev lo")
    add_vrf(r1, "RED", 10)
    add_vrf(r1, "ul2", 1002)
    r1.cmd_raises("ip link add br0 type bridge vlan_filtering 1 stp_state 0")
    r1.cmd_raises("ip link set br0 up")
    for vni in VNIS:
        r1.cmd_raises("bridge vlan add vid %d dev br0 self" % vni)
        r1.cmd_raises(
            "ip link add vxlan%d type vxlan dstport 4790 local %s nolearning external"
            " vnifilter" % (vni, VTEP)
        )
        r1.cmd_raises("ip link set vxlan%d master br0 addrgenmode none" % vni)
        r1.cmd_raises("bridge vlan del vid 1 dev vxlan%d" % vni)
        carry_vni(r1, "vxlan%d" % vni, vni, vni)
        r1.cmd_raises("ip link set vxlan%d up" % vni)
    add_vni(r1, 4001, "RED", VTEP)
    add_subnet(r1, "red1", "RED", "10.10.1.1/24")
    # hostbond1 comes later: the first segment bgpd hears of is hostbond2
    segment_in_all_vlans(r1, 2)
    for router in (r1, r2):
        router.load_frr_config(
            os.path.join(CWD, "numbers", router.name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    r2.cmd_raises("ip route add %s/32 dev r2-eth0" % VTEP)
    yield tgen
    tgen.stop_topology()


def number_of(r1, number):
    "The number in the RD of hostbond<number> and the RD."
    rds = fragment_rds(r1, number)
    assert len(rds) == 1 and rds[0], "hostbond%d has the RDs %s" % (number, rds)
    return int(rds[0].split(":")[1]), rds[0]


def steady(tgen, what):
    "r2 has all of r1 under the RDs of numbers/r1/frr.conf."
    r2 = tgen.gears["r2"]
    expect(session(r2, R1), "%s: no session" % what, count=90)
    for vni in VNIS:
        expect(has_rd(r2, "imet", "%s:%d" % (VTEP, vni)), "%s: bd%d" % (what, vni))
    expect(has_rd(r2, RED_NET, "%s:4001" % VTEP), "%s: RED" % what)
    for number in (1, 2):
        expect(segment_under(r2, number), "%s: hostbond%d" % (what, number))


def restart_bgpd(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.killRouterDaemons(["bgpd"])
    expect(session(r2, R1, up=False), "the session outlives bgpd")
    error = r1.net.startRouterDaemons(["bgpd"])
    assert error == "", "starting bgpd: %s" % error


def test_start(tgen):
    "hostbond2 has its RD, hostbond1 comes and has another one."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(session(r2, R1), "no session", count=90)
    expect(segment_under(r2, 2), "hostbond2")
    segment_in_all_vlans(r1, 1)
    steady(tgen, "hostbond1 made")
    assert number_of(r1, 1) != number_of(r1, 2)
    for number in (1, 2):
        starts = fragment_starts(r1, number)
        assert starts == [number_of(r1, number)[0]], "hostbond%d" % number


def test_segments_keep_their_rds_over_a_restart(tgen):
    """Both segments end, whichever of them the start had first. hostbond1
    comes first, hostbond2 behind it, then hostbond1 ends and comes again:
    bgpd had hostbond1 first, zebra has it behind hostbond2. bgpd is killed
    and started, and zebra tells it of both in its own order. r2 sees the RDs
    it saw before."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    def end(number):
        def segment_ended():
            got = rds_by_kind(r2)
            if got is None:
                return "no answer of r2's bgpd"
            return got.get("es " + esi(number)) or got.get("ead-es " + esi(number))

        segment_of(r1, number, False)
        expect(segment_ended, "hostbond%d ended" % number)

    def make(number):
        segment_of(r1, number, True)
        expect(segment_under(r2, number), "hostbond%d again" % number)

    end(1)
    end(2)
    make(1)
    make(2)
    end(1)
    make(1)
    kinds = ["%s %s" % (kind, esi(n)) for kind in ("es", "ead-es") for n in (1, 2)]
    got = rds_by_kind(r2)
    before = {kind: got.get(kind) for kind in kinds}
    restart_bgpd(tgen)
    steady(tgen, "bgpd started again")
    got = rds_by_kind(r2)
    after = {kind: got.get(kind) for kind in kinds}
    assert after == before, "the segments changed their RDs over the restart"


@pytest.mark.parametrize("how", ["auto-index", "configured"])
def test_bridge_domain_takes_the_number_of_a_segment(tgen, how):
    """bd200 is given the number of hostbond1's RD: r2 has bd200's multicast
    route under it, the segment's routes under another RD and none under the
    old one."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    number, rd = number_of(r1, 1)
    starts = fragment_starts(r1, 1)
    want = rd_index(number) if how == "auto-index" else rd_ipv4(VTEP, number)
    edits_ok(r1, bd_rd(200, want))
    try:
        expect(has_rd(r2, "imet", rd), "bd200 under the segment's RD", count=20)
        expect(segment_under(r2, 1, other_than=rd), "hostbond1 did not move")
        assert fragment_starts(r1, 1) == starts
        # a segment that has to move goes to its start, where that is free
        on_start = number_of(r1, 1)[0] == starts[0]
        assert on_start == (number != starts[0]), "the segment's new number"
    finally:
        edits_ok(r1, bd_rd(200, None, had=True))
        steady(tgen, "bd200's RD automatic again")


def test_bridge_domain_with_the_number_of_a_segment_as_its_vni(tgen):
    "The same for a new bridge domain whose VNI is the number."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    number, rd = number_of(r1, 1)
    name = "bd%d" % number
    vpls = {
        "name": name,
        "vrf": "RED",
        "domain": [{"name": "dc", "evpn": {"vni": number}}],
    }
    add_vni(r1, number, "RED", VTEP)
    edits_ok(r1, [("merge", SERVICES, {"frr-services:services": {"vpls": [vpls]}})])
    try:
        expect(has_rd(r2, "imet", rd), "%s under the segment's RD" % name, count=20)
        expect(segment_under(r2, 1, other_than=rd), "hostbond1 did not move")
    finally:
        edit_ok(r1, "delete", SERVICES + "/vpls[name='%s']" % name)
        del_vni(r1, number)
        steady(tgen, "%s removed" % name)


@pytest.mark.parametrize("how", ["auto-index", "configured"])
def test_ip_vrf_takes_the_number_of_a_segment(tgen, how):
    "The same for the IP-VRF of RED and its IP prefix route."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    number, rd = number_of(r1, 1)
    want = rd_index(number) if how == "auto-index" else rd_ipv4(VTEP, number)
    edits_ok(r1, ipvrf_rd("RED", want))
    try:
        expect(has_rd(r2, RED_NET, rd), "RED under the segment's RD", count=20)
        expect(segment_under(r2, 1, other_than=rd), "hostbond1 did not move")
    finally:
        edits_ok(r1, ipvrf_rd("RED", None, had=True))
        steady(tgen, "RED's RD automatic again")


def test_two_bridge_domains_exchange_their_numbers(tgen):
    "bd200 and bd300 with rd auto-index 1200 and 1300, exchanged in one commit."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    bds = {200: 1200, 300: 1300}

    def vni_rds(want):
        def check():
            got = {}
            for vni in want:
                out = show(r1, "show bgp l2vpn evpn vni %d json" % vni) or {}
                got[vni] = out.get("rd")
            return None if got == want else got

        return check

    edits_ok(r1, bd_rd(200, rd_index(bds[200])) + bd_rd(300, rd_index(bds[300])))
    for number in bds.values():
        expect(has_rd(r2, "imet", "%s:%d" % (VTEP, number)), "auto-index %d" % number)
    edits_ok(
        r1,
        bd_rd(200, rd_index(bds[300]), had=True)
        + bd_rd(300, rd_index(bds[200]), had=True),
    )
    expect(
        vni_rds({200: "%s:%d" % (VTEP, bds[300]), 300: "%s:%d" % (VTEP, bds[200])}),
        "the numbers exchanged",
    )
    for number in bds.values():
        expect(has_rd(r2, "imet", "%s:%d" % (VTEP, number)), "auto-index %d" % number)
    edits_ok(r1, bd_rd(200, None, had=True) + bd_rd(300, None, had=True))
    steady(tgen, "both automatic again")


def back_to_the_router_id(tgen, edits):
    r1 = tgen.gears["r1"]
    edits_ok(r1, edits + [router_id(VTEP)])
    steady(tgen, "the router-id %s again" % VTEP)


def test_router_id_and_evi_limit_in_one_commit(tgen):
    """The router-id and ead-es-route-evi-limit 1 in one commit: each segment
    has three EAD per ES routes, and neither r1 nor r2 has a route under an RD
    of the old router ID."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    limit = "/domain[name='dc']/evpn/multihoming/ead-es-route-evi-limit"
    edits_ok(
        r1,
        [
            router_id("10.0.0.7"),
            domain(evpn={"multihoming": {"ead-es-route-evi-limit": 1}}),
        ],
    )
    try:
        expect(session(r2, R1), "no session under the new router ID", count=90)

        def split(router):
            def check():
                got = rds_by_kind(router) or {}
                rds = [
                    rd for rd in got.get("ead-es " + esi(1), []) if "10.0.0.7:" in rd
                ]
                return None if len(rds) == len(VNIS) else got

            return check

        left = {}
        for router in (r1, r2):
            what = "three EAD per ES routes at %s" % router.name
            expect(split(router), what, count=20)
            _, left[router.name] = topotest.run_and_expect(
                no_rd_of(router, VTEP), None, count=20, wait=1
            )
        assert left == {"r1": None, "r2": None}, "routes under the old router ID"
    finally:
        edits_ok(r1, [("delete", SERVICES + limit, None), router_id(VTEP)])
        # what this commit may leave in bgpd's tables is not for the next test
        restart_bgpd(tgen)
        steady(tgen, "the router-id %s again" % VTEP)


def evpn_off(on_edits):
    "The edits that disable the domain's VXLAN, and those that enable it again."
    path = SERVICES + "/domain[name='dc']/transport/vxlan/admin-state"
    off = [domain(transport={"vxlan": {"admin-state": "disable"}})]
    return off, [("delete", path, None)] + on_edits


def test_router_id_changed_while_evpn_is_off(tgen):
    """EVPN off: r2 has nothing of r1. The router-id changed, EVPN on: r1's
    routes, those of the segments too, are under the new one alone."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    off, on = evpn_off([])
    edits_ok(r1, off)
    expect(no_rd_of(r2, VTEP), "EVPN off")
    edits_ok(r1, [router_id("10.0.0.7")])
    edits_ok(r1, on)
    try:
        expect(has_rd(r2, "imet", "10.0.0.7:100"), "bd100 with EVPN on", count=90)
        for number in (1, 2):
            expect(segment_under(r2, number), "hostbond%d with EVPN on" % number)
        for router in (r1, r2):
            expect(no_rd_of(router, VTEP), "left at %s" % router.name, count=20)
    finally:
        back_to_the_router_id(tgen, [])


def test_domain_moved_to_another_instance_and_back(tgen):
    """The domain runs over the vrf entry spare instead of vrf default: that
    instance has the segments' routes under its router ID. vrf default gets
    another router-id meanwhile, and the domain comes back: nothing is left in
    its table under the old one."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    bgp = {"autonomous-system": 65001, "router-id": "10.0.0.9"}
    spare = {
        "name": "spare",
        "linux-vrf": "ul2",
        "type": "underlay",
        "frr-bgp:bgp": bgp,
    }
    family = "/neighbor-defaults/address-family/l2vpn-evpn/admin-state"
    enabled = {"address-family": {"l2vpn-evpn": {"admin-state": "enable"}}}
    edits_ok(
        r1,
        [
            ("delete", BGP + family, None),
            ("merge", vrf_xpath("spare"), {"frr-vrf:vrf": [spare]}),
            domain(**{"underlay-vrf": "spare"}),
        ],
    )
    for number in (1, 2):
        expect(segment_under(r1, number), "hostbond%d in spare" % number)
    expect(no_rd_of(r1, VTEP), "left in spare")
    edits_ok(r1, [router_id("10.0.0.7")])
    edits_ok(
        r1,
        [
            ("merge", BGP, {"frr-bgp:bgp": {"neighbor-defaults": enabled}}),
            domain(**{"underlay-vrf": "default"}),
            ("delete", vrf_xpath("spare"), None),
        ],
    )
    try:
        expect(session(r2, R1), "no session with EVPN back", count=90)
        for number in (1, 2):
            expect(segment_under(r2, number), "hostbond%d back" % number)
        expect(has_rd(r2, "imet", "10.0.0.7:100"), "bd100 back")
        for router in (r1, r2):
            for address in (VTEP, "10.0.0.9"):
                what = "%s left at %s" % (address, router.name)
                expect(no_rd_of(router, address), what, count=20)
    finally:
        back_to_the_router_id(tgen, [])


@pytest.mark.parametrize("ends", ["session", "neighbor"])
def test_router_id_of_zebra_waits_for_the_session(tgen, ends):
    """No router-id is written, bgpd has the one of zebra, 10.0.0.1. bd200 has
    the RD 10.0.0.7:N, N the number of hostbond1. zebra's router ID becomes
    10.0.0.7: with a session up nothing changes. The session ends, or a commit
    removes the neighbor: bd200 is under its RD, hostbond1 under another."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edit_ok(r1, "delete", BGP + "/router-id")
    steady(tgen, "zebra's router ID")
    number, before = number_of(r1, 1)
    rd = "10.0.0.7:%d" % number
    edits_ok(r1, bd_rd(200, rd_ipv4("10.0.0.7", number)))
    expect(has_rd(r2, "imet", rd), "bd200 under its RD")
    neighbor = {"address": R2, "remote-as": 65000}

    def used():
        out = show(r1, "show bgp vrfs default json") or {}
        return out.get("default", {}).get("routerId")

    def router_id_is(address):
        return lambda: None if used() == address else used()

    r1.cmd_raises("ip addr add 10.0.0.7/32 dev lo")
    r1.cmd_raises("ip addr del %s/32 dev lo" % VTEP)
    try:
        early, _ = topotest.run_and_expect(used, "10.0.0.7", count=6, wait=1)
        assert not early, "bgpd took a router ID with a session up"
        assert fragment_rds(r1, 1) == [before], "hostbond1 moved with a session up"
        expect(has_rd(r2, "imet", rd), "bd200 with a session up", count=5)
        if ends == "session":
            edits_ok(r2, [r2_session(r2, R1, False)])
            expect(router_id_is("10.0.0.7"), "the router ID after the session")
            edits_ok(r2, [r2_session(r2, R1, True)])
        else:
            edit_ok(r1, "delete", BGP + "/neighbor[address='%s']" % R2)
            expect(router_id_is("10.0.0.7"), "the router ID after the neighbor")
            edits_ok(r1, [("merge", BGP, {"frr-bgp:bgp": {"neighbor": [neighbor]}})])
        expect(session(r2, R1), "no session again", count=90)
        expect(has_rd(r2, "imet", "10.0.0.7:100"), "bd100 under the new router ID")
        expect(has_rd(r2, "imet", rd), "bd200 under its RD again", count=20)
        expect(segment_under(r2, 1, other_than=rd), "hostbond1 did not move")
    finally:
        r1.cmd_raises("ip addr add %s/32 dev lo" % VTEP)
        r1.cmd_raises("ip addr del 10.0.0.7/32 dev lo")
        edits_ok(r1, bd_rd(200, None, had=True) + [router_id(VTEP)])
        steady(tgen, "the router-id written again")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
