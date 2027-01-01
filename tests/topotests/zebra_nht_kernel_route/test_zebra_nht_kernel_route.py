#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
Who asked zebra about a next hop hears that the kernel's own route is gone.

zebra asks the dataplane for nothing when a route of the kernel goes, so no
answer comes behind which the next hops would be looked at. r1 has a default
route of the kernel, in the default VRF or in the VRF red, for IPv4 or IPv6. A
client asks for the default route itself, as ospfd does, and for a host behind it.
Each hears once of each change, and nothing when nothing changed for it.

r1-eth0 and r1-eth1 are in the default VRF, r1-eth2 and r1-eth3 in red.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.nht_recorder import Recorder
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.sharpd,
    pytest.mark.staticd,
]

VRFS = ("default", "red")
TABLE_RED = 1003
IP = {"ipv4": "ip -4", "ipv6": "ip -6"}
SHOW = {"ipv4": "ip", "ipv6": "ipv6"}
DEFAULT = {"ipv4": "0.0.0.0/0", "ipv6": "::/0"}
GATEWAY = {"ipv4": "192.168.%d.2", "ipv6": "2001:db8:%d::2"}
ADDRESS = {"ipv4": "192.168.%d.1/24", "ipv6": "2001:db8:%d::1/64"}
# only the default route covers these: one for the recorder, for staticd, for bgpd
HOST = {"ipv4": "198.51.100.1", "ipv6": "2001:db8:f0::1"}
STATIC = {"ipv4": "10.8.0.0/24", "ipv6": "2001:db8:80::/64"}
NEIGHBOR = {"ipv4": "198.51.100.20", "ipv6": "2001:db8:f0::20"}
# a host route of the kernel and of sharpd, the network around it, and a next hop
# that sharpd's route never reaches
LEAF = {"ipv4": "10.9.0.5", "ipv6": "2001:db8:90::5"}
AROUND = {"ipv4": "10.9.0.0/16", "ipv6": "2001:db8:90::/64"}
UNREACHED = {"ipv4": "198.51.100.99", "ipv6": "2001:db8:f0::99"}
LENGTH = {"ipv4": 32, "ipv6": 128}

MANY = 100000
ASKED_OF_MANY = 200


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Set up and tear down the topology"
    links = {"s%d" % link: ("r1",) for link in range(4)}
    tgen = Topogen(links, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table %d" % TABLE_RED)
    r1.cmd_raises("ip link set red up")
    for link in (2, 3):
        r1.cmd_raises("ip link set r1-eth%d master red" % link)
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        extra_daemons=["sharpd", "staticd", ("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    "r1 without a default route, before and behind each test"
    router = tgen.gears["r1"]
    clean(router)
    yield router
    clean(router)


def clean(r1):
    "No route of a test is left, every link is up"
    for link in range(4):
        r1.cmd_raises("ip link set r1-eth%d up" % link)
        for family in IP:
            nodad = " nodad" if family == "ipv6" else ""
            r1.cmd_raises(
                "%s addr replace %s dev r1-eth%d%s"
                % (IP[family], ADDRESS[family] % link, link, nodad)
            )
    for family in IP:
        for table in ("main", TABLE_RED):
            r1.cmd_raises(
                "while %s route del default table %s 2>/dev/null; do :; done"
                % (IP[family], table)
            )
            r1.cmd_raises(
                "%s route flush %s table %s" % (IP[family], LEAF[family], table)
            )
            r1.cmd_raises(
                "%s route flush %s table %s" % (IP[family], AROUND[family], table)
            )
        for vrf in VRFS:
            expect(rib(r1, vrf, family, DEFAULT[family], []), "no default route")


@pytest.fixture(name="recorder")
def fixture_recorder(r1):
    "A client of zebra that writes down what it is told"
    client = Recorder(r1)
    yield client
    client.end()


def expect(check, what, count=60, wait=0.5):
    "check() returns None in the end"
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def vrf_id(r1, vrf):
    "The number of the VRF"
    if vrf == "default":
        return 0
    return json.loads(r1.cmd_raises("ip -j link show %s" % vrf))[0]["ifindex"]


def links_of(vrf):
    "The two links of r1 in the VRF"
    return (0, 1) if vrf == "default" else (2, 3)


def entries(r1, vrf, family, prefix):
    "zebra's entries of the prefix"
    show = "show %s route vrf %s %s json" % (SHOW[family], vrf, prefix)
    return r1.vtysh_cmd(show, isjson=True).get(prefix) or []


def rib(r1, vrf, family, prefix, links, protocol="kernel"):
    """A check: zebra's routes of the protocol for the prefix are over these links,
    the one in use first."""

    def check():
        found = [
            (not entry.get("selected"), entry["nexthops"][0].get("interfaceName"))
            for entry in entries(r1, vrf, family, prefix)
            if entry["protocol"] == protocol
        ]
        over = [name for _, name in sorted(found)]
        return None if over == ["r1-eth%d" % link for link in links] else found

    return check


def route(r1, vrf, family, verb, link, prefix="default", metric=100):
    "A route of the kernel over the link"
    r1.cmd_raises(
        "%s route %s %s via %s dev r1-eth%d vrf %s metric %d"
        % (IP[family], verb, prefix, GATEWAY[family] % link, link, vrf, metric)
        if vrf != "default"
        else "%s route %s %s via %s dev r1-eth%d metric %d"
        % (IP[family], verb, prefix, GATEWAY[family] % link, link, metric)
    )


def told(recorder, address, vrf):
    "What the recorder heard of the address, one truth for each message"
    return [bool(answer["nexthops"]) for answer in recorder.of(address, vrf)]


def goes(r1, vrf, family, how):
    "The default route over the first link of the VRF goes. The links zebra has then."
    first, second = links_of(vrf)
    if how == "deleted":
        route(r1, vrf, family, "del", first)
        return []
    if how == "link down":
        r1.cmd_raises("ip link set r1-eth%d down" % first)
        return []
    if how == "replaced":
        route(r1, vrf, family, "replace", second)
    else:
        route(r1, vrf, family, "del", first)
    return [second]


@pytest.mark.parametrize("how", ["deleted", "link down", "replaced", "another metric"])
@pytest.mark.parametrize("family", IP)
@pytest.mark.parametrize("vrf", VRFS)
def test_default_route_goes(r1, recorder, vrf, family, how):
    """The default route goes, or another one takes its place. The client hears that
    it is gone, and of the other one if there is one, no more and no less."""
    first, second = links_of(vrf)
    number = vrf_id(r1, vrf)
    questions = (DEFAULT[family], HOST[family])

    route(r1, vrf, family, "add", first)
    links = [first]
    if how == "another metric":
        route(r1, vrf, family, "add", second, metric=200)
        links.append(second)
    expect(rib(r1, vrf, family, DEFAULT[family], links), "the kernel's default route")
    for question in questions:
        recorder.ask(question, number, default=True)
        recorder.wait(question, number)

    left = goes(r1, vrf, family, how)
    expect(rib(r1, vrf, family, DEFAULT[family], left), "the default route behind it")
    recorder.fence()
    heard = {question: told(recorder, question, number) for question in questions}
    want = [True, False, True] if left else [True, False]
    assert heard == {question: want for question in questions}


@pytest.mark.parametrize("covered", [False, True], ids=["alone", "covered"])
@pytest.mark.parametrize("family", IP)
@pytest.mark.parametrize("vrf", VRFS)
def test_entry_out_of_use_stays(r1, recorder, vrf, family, covered):
    """A route of the kernel goes and the prefix keeps an entry of sharpd, whose next
    hop is out of reach. A host there has the route around it now, or none."""
    first, second = links_of(vrf)
    number = vrf_id(r1, vrf)
    prefix = "%s/%d" % (LEAF[family], LENGTH[family])
    unused = "routes vrf %s %s" % (vrf, LEAF[family])

    def sharpd_has_one():
        return "sharp" in [e["protocol"] for e in entries(r1, vrf, family, prefix)]

    if covered:
        route(r1, vrf, family, "add", second, AROUND[family])
        expect(rib(r1, vrf, family, AROUND[family], [second]), "the route around it")
    route(r1, vrf, family, "add", first, prefix)
    expect(rib(r1, vrf, family, prefix, [first]), "the kernel's route")
    r1.vtysh_cmd("sharp install %s nexthop %s 1" % (unused, UNREACHED[family]))
    try:
        expect(lambda: None if sharpd_has_one() else "none", "sharpd's route")
        recorder.ask(LEAF[family], number)
        recorder.wait(LEAF[family], number)
        route(r1, vrf, family, "del", first, prefix)
        expect(rib(r1, vrf, family, prefix, []), "the prefix without the kernel's")
        recorder.fence()
        assert told(recorder, LEAF[family], number) == [True, covered]
    finally:
        r1.vtysh_cmd("sharp remove %s 1" % unused)
        expect(lambda: "there" if sharpd_has_one() else None, "no route of sharpd")


def static_installed(r1, vrf, family, there):
    "A check: staticd's route over a gateway behind the default route is in use, or not"

    def check():
        found = entries(r1, vrf, family, STATIC[family])
        used = any(entry.get("installed") for entry in found)
        return None if used == there else found

    return check


def neighbor_reached(r1, vrf, family, there):
    "A check: bgpd has a way to its neighbor behind the default route, or has none"

    def check():
        out = r1.vtysh_cmd("show bgp vrf %s nexthop json" % vrf, isjson=True)
        tree = out.get(vrf, out)
        nexthop = tree.get(family, {}).get(NEIGHBOR[family])
        if nexthop is None:
            return "no such next hop: %s" % out
        return None if bool(nexthop.get("valid")) == there else nexthop

    return check


@pytest.mark.parametrize(
    "check", [static_installed, neighbor_reached], ids=["staticd", "bgpd"]
)
@pytest.mark.parametrize("family", IP)
@pytest.mark.parametrize("vrf", VRFS)
def test_daemon_follows(r1, vrf, family, check):
    "What a daemon builds on the kernel's default route goes with it and comes back"
    first, _ = links_of(vrf)
    for _ in range(2):
        route(r1, vrf, family, "add", first)
        expect(check(r1, vrf, family, True), "with the default route")
        route(r1, vrf, family, "del", first)
        expect(check(r1, vrf, family, False), "without it", count=20)


def test_nothing_is_told_of_the_others(r1, recorder):
    """Many routes, and some of them are asked for. The default route comes and goes:
    of a route that did not change there is no message."""
    first, _ = links_of("default")
    hosts = ["10.64.%d.%d" % (at // 250, at % 250) for at in range(ASKED_OF_MANY)]

    def count():
        out = r1.vtysh_cmd("show ip route summary json", isjson=True)
        return sum(r["fib"] for r in out["routes"] if r["type"] == "sharp")

    gateway = GATEWAY["ipv4"] % first
    r1.vtysh_cmd("sharp install routes 10.64.0.0 nexthop %s %d" % (gateway, MANY))
    try:
        expect(lambda: None if count() == MANY else count(), "the routes", 300, 1)
        for question in hosts + [HOST["ipv4"]]:
            recorder.ask(question, default=True)
            recorder.wait(question)
        for _ in range(3):
            route(r1, "default", "ipv4", "add", first)
            expect(
                rib(r1, "default", "ipv4", "0.0.0.0/0", [first]), "the default route"
            )
            route(r1, "default", "ipv4", "del", first)
            expect(rib(r1, "default", "ipv4", "0.0.0.0/0", []), "no default route")
        recorder.fence()
        assert {tuple(told(recorder, host, 0)) for host in hosts} == {(True,)}
        assert told(recorder, HOST["ipv4"], 0) == [False] + [True, False] * 3
    finally:
        r1.vtysh_cmd("sharp remove routes 10.64.0.0 %d" % MANY)
        expect(lambda: None if count() == 0 else count(), "no route left", 300, 1)


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
