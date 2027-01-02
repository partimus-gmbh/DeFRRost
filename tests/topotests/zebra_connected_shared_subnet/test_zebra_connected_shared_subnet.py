#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two addresses of one subnet on one interface: zebra has one connected route
of the subnet as long as one of them is usable, and the local route of each
address as long as that address is there.

What zebra must have is read from the kernel each time: the routes it has of
its own on the interface say which subnets are connected, its addresses which
hosts are local.

Each case runs with IPv4 (a primary and a secondary address) and with IPv6:

- both addresses in the file zebra starts with, and both in one commit, in
  both orders, on an interface that is up, is shut down, or comes later
- both configured one after the other, and both added with `ip`, removed in
  both orders
- the interface goes down and comes up, moves into a VRF
- zebra restarts with and without graceful restart (-K), and an address goes and
  comes back while it is away
- the first address has no route of its own in the kernel (noprefixroute), and
  a route somebody adds for its subnet is the connected one until it is deleted
  or goes with the link or the last address, and while there is a carrier
- routes of every form that somebody gave the kernel, while an interface loses
  its link, its carrier or its last IPv4 address
- one IPv4 address with two prefix lengths
- IPv6 with duplicate address detection
- the first address has no route of its own in the kernel, and a route is added
  while another interface has an address of the subnet that is not usable, over
  two interfaces at once, or right before the link goes down
- a static route through the subnet, with one address and with two

r1 runs mgmtd, zebra and staticd. Each case has an interface of its own and
runs also when another one failed.
"""

import functools
import ipaddress
import json
import os
import sys

import pytest
from lib import static_model, topotest
from lib.mgmt_edit import config
from lib.topogen import Topogen
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

VRF = "red"
BOTH = pytest.mark.parametrize("af", [4, 6])


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    # the removal of a primary address leaves the secondaries of its subnet
    r1.cmd_raises("sysctl -w net.ipv4.conf.all.promote_secondaries=1")
    r1.cmd_raises("ip link add %s type vrf table 1000" % VRF)
    r1.cmd_raises("ip link set %s up" % VRF)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


class Case:
    """An interface with the addresses a and b of one subnet, and what was
    wrong with zebra's routes in each step."""

    count = 0

    def __init__(self, tgen, af, ifname=None, create=True):
        self.r1 = tgen.gears["r1"]
        self.af = af
        self.vrf = None
        self.wrong = []
        number = 0
        if ifname is None:
            Case.count += 1
            number = Case.count
            ifname = "d%d" % number
        self.ifname = ifname
        if af == 4:
            self.a, self.b = ("10.77.%d.%d/24" % (number, host) for host in (1, 2))
            self.gateway = "10.77.%d.9" % number
            self.far = "198.51.100.%d/32" % number
        else:
            net = "2001:db8:77:%x::" % number if number else "2001:db8:77::"
            self.a, self.b = ("%s%d/64" % (net, host) for host in (1, 2))
            self.gateway = net + "9"
            self.far = "2001:db8:99::%x/128" % number
        if number and create:
            self.create()

    def create(self):
        self.r1.cmd_raises("ip link add %s type dummy" % self.ifname)
        self.r1.cmd_raises("ip link set %s up" % self.ifname)

    def ip(self, what):
        self.r1.cmd_raises("ip -%d %s" % (self.af, what))

    def add(self, address, extra=""):
        self.ip("addr add %s dev %s %s" % (address, self.ifname, extra))

    def delete(self, address):
        self.ip("addr del %s dev %s" % (address, self.ifname))

    def line(self, address):
        return "%s address %s" % ("ip" if self.af == 4 else "ipv6", address)

    def one_commit(self, *lines):
        "lines under the interface in one commit."
        path = "/tmp/%s-v%d.conf" % (self.ifname, self.af)
        text = "interface %s\n%s\nexit\n" % (self.ifname, "\n".join(lines))
        self.r1.cmd_raises("cat > %s <<'EOF'\n%sEOF\n" % (path, text))
        status, out, err = self.r1.net.cmd_status("vtysh -f " + path, warn=False)
        assert status == 0 and "%" not in out, "%s: %s%s" % (lines, out, err)

    def commit(self, line):
        config(
            self.r1,
            "configure terminal\ninterface %s\n%s\nend\n" % (self.ifname, line),
        )

    def kernel(self):
        "The link's flags and the kernel's global addresses on the interface."
        link = json.loads(
            self.r1.cmd_raises("ip -j -%d addr show dev %s" % (self.af, self.ifname))
            or "[]"
        )
        link = [entry for entry in link if entry]
        if not link:
            return [], []
        return link[0]["flags"], [
            info for info in link[0]["addr_info"] if info["scope"] == "global"
        ]

    def has(self, addresses):
        """None when the kernel has addresses and no other, and has found no
        duplicate of them (which it does not look for on a link that is down)."""
        flags, infos = self.kernel()
        got = sorted(
            "%s/%d" % (info["local"], info["prefixlen"])
            for info in infos
            if not ("UP" in flags and info.get("tentative"))
        )
        return None if got == sorted(addresses) else got

    def differs(self):
        """None when zebra has a connected route for each one the kernel has
        and a local route for each address, else what is missing and what is
        there without them."""
        flags, infos = self.kernel()
        want = {"connected": set(), "local": set()}
        if "LOWER_UP" in flags:
            routes = json.loads(
                self.r1.cmd_raises(
                    "ip -j -%d route show %s dev %s"
                    % (self.af, "vrf " + self.vrf if self.vrf else "", self.ifname)
                )
                or "[]"
            )
            want["connected"] = {
                route["dst"]
                for route in routes
                if "/" in route["dst"] and not route["dst"].startswith("f")
            }
            for info in infos:
                host = ipaddress.ip_interface(
                    "%s/%d" % (info["local"], info["prefixlen"])
                )
                want["local"].add("%s/%d" % (host.ip, host.max_prefixlen))
        shown = json.loads(
            self.r1.vtysh_cmd(
                "show %s route%s json"
                % (
                    "ip" if self.af == 4 else "ipv6",
                    " vrf " + self.vrf if self.vrf else "",
                )
            )
        )
        got = {"connected": set(), "local": set()}
        for prefix, entries in shown.items():
            for entry in entries:
                if entry["protocol"] not in got or not entry.get("selected"):
                    continue
                if prefix.startswith("fe80"):
                    continue
                # an address that is its own subnet: only its local route is used
                if entry["protocol"] == "connected" and prefix in want["local"]:
                    continue
                if any(
                    hop.get("interfaceName") == self.ifname for hop in entry["nexthops"]
                ):
                    got[entry["protocol"]].add(prefix)
        wrong = {}
        for kind in want:
            if want[kind] - got[kind]:
                wrong["no " + kind] = sorted(want[kind] - got[kind])
            if got[kind] - want[kind]:
                wrong["stale " + kind] = sorted(got[kind] - want[kind])
        return wrong or None

    def check(self, step, *addresses):
        """The kernel has addresses. What is wrong with zebra's routes then
        is kept for done(), so that each step of a case is seen."""
        ok, got = topotest.run_and_expect(
            functools.partial(self.has, addresses), None, count=40, wait=0.5
        )
        assert ok, "%s: the kernel has %s, not %s" % (step, got, addresses)

        # right three times in a row: a route may go late
        right = []

        def settled():
            wrong = self.differs()
            right.append(wrong is None)
            return wrong if wrong else (None if all(right[-3:]) else "not settled")

        wrong = retry(retry_timeout=10, retry_sleep=0.5)(settled)()
        if wrong:
            self.wrong.append("%s: %s" % (step, wrong))

    def done(self):
        assert not self.wrong, "zebra's routes on %s: %s" % (
            self.ifname,
            "; ".join(self.wrong),
        )


@BOTH
def test_startup_file(tgen, af):
    "Both are in the file zebra starts with."
    case = Case(tgen, af, ifname="r1-eth0")
    case.check("started", case.a, case.b)
    case.done()


@BOTH
@pytest.mark.parametrize("swap", [False, True])
def test_one_commit(tgen, af, swap):
    "Both come in one commit, then the interface goes down and comes up."
    case = Case(tgen, af)
    first, second = (case.b, case.a) if swap else (case.a, case.b)
    case.one_commit(case.line(first), case.line(second))
    case.check("both in one commit", first, second)
    case.r1.cmd_raises("ip link set %s down" % case.ifname)
    case.check("down", first, second)
    case.r1.cmd_raises("ip link set %s up" % case.ifname)
    case.check("up again", first, second)
    case.done()


@BOTH
def test_one_commit_shutdown(tgen, af):
    "Both come in one commit on an interface that is shut down."
    case = Case(tgen, af)
    case.commit("shutdown")
    case.one_commit(case.line(case.a), case.line(case.b))
    case.check("shut down")
    case.commit("no shutdown")
    case.check("no longer shut down", case.a, case.b)
    case.done()


@BOTH
def test_interface_comes_later(tgen, af):
    "Both are configured before the interface exists."
    case = Case(tgen, af, create=False)
    case.one_commit(case.line(case.a), case.line(case.b))
    case.create()
    case.check("interface created", case.a, case.b)
    case.done()


@BOTH
@pytest.mark.parametrize("how", ["configured", "kernel"])
@pytest.mark.parametrize("first_out", ["first", "second"])
def test_one_by_one(tgen, af, how, first_out):
    "One comes after the other, they go in either order."
    case = Case(tgen, af)
    if how == "configured":
        add = lambda address: case.commit(case.line(address))
        delete = lambda address: case.commit("no " + case.line(address))
    else:
        add, delete = case.add, case.delete
    add(case.a)
    case.check("first added", case.a)
    add(case.b)
    case.check("second added", case.a, case.b)
    out, stays = (case.a, case.b) if first_out == "first" else (case.b, case.a)
    delete(out)
    case.check("%s removed" % first_out, stays)
    delete(stays)
    case.check("both removed")
    case.done()


@BOTH
def test_replaced_in_one_commit(tgen, af):
    "One commit takes the address and brings another of its subnet."
    case = Case(tgen, af)
    case.commit(case.line(case.a))
    case.check("first added", case.a)
    case.one_commit("no " + case.line(case.a), case.line(case.b))
    case.check("replaced", case.b)
    case.done()


def test_primary_takes_secondary(tgen):
    "The removal of the primary takes the secondary, without promote_secondaries."
    case = Case(tgen, 4)
    case.r1.cmd_raises("sysctl -w net.ipv4.conf.all.promote_secondaries=0")
    try:
        case.r1.cmd_raises(
            "sysctl -w net.ipv4.conf.%s.promote_secondaries=0" % case.ifname
        )
        case.add(case.a)
        case.add(case.b)
        case.check("both added", case.a, case.b)
        case.delete(case.a)
        case.check("primary removed")
    finally:
        case.r1.cmd_raises("sysctl -w net.ipv4.conf.all.promote_secondaries=1")
    case.done()


@BOTH
def test_down_up_and_vrf(tgen, af):
    "Both are in the kernel: the interface goes down, comes up, moves into a VRF."
    case = Case(tgen, af)
    case.add(case.a)
    case.add(case.b)
    case.check("both added", case.a, case.b)
    case.r1.cmd_raises("ip link set %s down" % case.ifname)
    case.check("down", case.a, case.b)
    case.r1.cmd_raises("ip link set %s up" % case.ifname)
    case.check("up again", case.a, case.b)
    case.r1.cmd_raises("ip link set %s master %s" % (case.ifname, VRF))
    case.vrf = VRF
    case.check("in the VRF", case.a, case.b)
    case.done()


@BOTH
def test_first_without_route(tgen, af):
    "The first has no route of its own in the kernel, the second has."
    case = Case(tgen, af)
    case.add(case.a, "noprefixroute")
    case.check("first added", case.a)
    case.add(case.b)
    case.check("second added", case.a, case.b)
    case.done()


@BOTH
def test_route_added_for_subnet(tgen, af):
    """The address has no route of its own in the kernel. One added by hand is
    the connected route, and is gone when it is deleted."""
    case = Case(tgen, af)
    subnet = str(ipaddress.ip_interface(case.a).network)
    case.add(case.a, "noprefixroute")
    case.check("address added", case.a)
    case.ip("route add %s dev %s" % (subnet, case.ifname))
    case.check("route added", case.a)
    case.ip("route del %s dev %s" % (subnet, case.ifname))
    case.check("route deleted", case.a)
    case.done()


@BOTH
def test_route_added_goes_with_the_link(tgen, af):
    """The address has no route of its own in the kernel. The one added by hand
    goes with the link, and with the last address for IPv4. For IPv4 the kernel
    tells of neither."""
    case = Case(tgen, af)
    subnet = str(ipaddress.ip_interface(case.a).network)
    case.add(case.a, "noprefixroute")
    case.ip("route add %s dev %s metric 100" % (subnet, case.ifname))
    case.check("route added", case.a)
    case.r1.cmd_raises("ip link set %s down" % case.ifname)
    case.check("down", case.a)
    case.r1.cmd_raises("ip link set %s up" % case.ifname)
    case.check("up", case.a)
    case.ip("route add %s dev %s metric 100" % (subnet, case.ifname))
    case.check("route added again", case.a)
    case.delete(case.a)
    case.check("last address deleted")
    case.done()


@BOTH
@pytest.mark.parametrize("added", ["with a carrier", "without a carrier"])
def test_route_added_and_the_carrier(tgen, af, added):
    """The address has no route of its own in the kernel. The one added by hand
    stays there without a carrier, and the kernel tells nothing of it when the
    carrier goes and comes."""
    case = Case(tgen, af)
    subnet = str(ipaddress.ip_interface(case.a).network)
    case.add(case.a, "noprefixroute")
    if added == "with a carrier":
        case.ip("route add %s dev %s metric 100" % (subnet, case.ifname))
        case.check("route added", case.a)
        case.r1.cmd_raises("ip link set %s carrier off" % case.ifname)
        case.check("carrier lost", case.a)
    else:
        case.r1.cmd_raises("ip link set %s carrier off" % case.ifname)
        case.check("carrier lost", case.a)
        case.ip("route add %s dev %s metric 100" % (subnet, case.ifname))
        case.check("route added", case.a)
    case.r1.cmd_raises("ip link set %s carrier on" % case.ifname)
    case.check("carrier back", case.a)
    case.done()


@pytest.mark.parametrize("whose", ["own", "other"])
@pytest.mark.parametrize("loss", ["link", "carrier", "last IPv4 address"])
def test_kernel_routes_through_a_loss(tgen, loss, whose):
    """Somebody gave the kernel routes in every form: over an interface with an
    IPv4 address, over one without, by a nexthop object. One of the interfaces
    loses something. What the kernel drops then it mostly drops in silence, and
    zebra has what the kernel has."""
    case = Case(tgen, 4)
    case.steps = 0
    r1, number = case.r1, Case.count
    # with an address, with another one, and without any
    own, other, bare = (case.ifname + end for end in ("", "x", "n"))
    for name in (other, bare):
        r1.cmd_raises("ip link add %s type dummy" % name)
        r1.cmd_raises("ip link set %s up" % name)
    case.add(case.a)
    address = "10.78.%d.1/24" % number
    r1.cmd_raises("ip addr add %s dev %s" % (address, other))
    # zebra numbers its own from the highest it saw: stay below
    objects = [1000000 - number * 100 - end for end in (1, 2, 3, 4)]
    ways = ("dev " + own, "dev " + bare, "blackhole", "dev " + other)
    for ident, how in zip(objects, ways):
        r1.cmd_raises("ip nexthop add id %d %s" % (ident, how))
        r1.cmd_raises("ip -6 nexthop add id %d %s" % (ident - 10, how))

    gateways = {4: "via " + case.gateway, 6: "via fe80::9 dev " + own}
    another = {4: "via 10.78.%d.9" % number, 6: "via fe80::9 dev " + other}
    routes = {}
    for af in (4, 6):
        forms = [
            "dev " + own,
            gateways[af],
            "nexthop %s nexthop %s" % (gateways[af], another[af]),
            "dev " + bare,
            "dev " + other,
        ] + ["nhid %d" % (ident - (10 if af == 6 else 0)) for ident in objects]
        for i, form in enumerate(forms):
            prefix = "10.%d.%d.0/24" if af == 4 else "2001:db8:%d:%d::/64"
            prefix = prefix % (80 + i, number)
            routes[prefix] = "IPv%d %s" % (af, form)
            r1.cmd_raises("ip -%d route add %s %s" % (af, prefix, form))

    def zebra():
        found = set()
        for command in ("show ip route json", "show ipv6 route json"):
            found |= set(json.loads(r1.vtysh_cmd(command)))
        return found

    def kernel():
        found = set()
        for af in (4, 6):
            entries = json.loads(r1.cmd_raises("ip -j -%d route show" % af) or "[]")
            found |= {entry["dst"] for entry in entries if "dst" in entry}
        return found

    def check(step):
        # zebra's queue goes in order: what came before this route is done
        case.steps += 1
        mark = "10.79.%d.%d" % (number, case.steps)
        r1.cmd_raises("ip route add blackhole %s/32" % mark)
        _, there = topotest.run_and_expect(
            lambda: mark + "/32" in zebra(), True, 40, 0.5
        )
        assert there, "%s: zebra does not come to %s" % (step, mark)
        has, want = zebra() & set(routes), kernel() & set(routes)
        for prefix in sorted(has ^ want):
            who = "zebra" if prefix in has else "the kernel"
            case.wrong.append("%s: %s only in %s" % (step, routes[prefix], who))
        return want

    assert check("all there") == set(routes)
    ifname = own if whose == "own" else other

    def shown():
        entry = json.loads(r1.vtysh_cmd("show interface %s json" % ifname))[ifname]
        up = (entry["administrativeStatus"], entry.get("operationalStatus", "down"))
        return up + (any("." in ip["address"] for ip in entry.get("ipAddresses", [])),)

    lose, back, state = {
        "link": ("link set %s down", "link set %s up", ("down", "down", True)),
        "carrier": (
            "link set %s carrier off",
            "link set %s carrier on",
            ("up", "down", True),
        ),
        "last IPv4 address": (
            "addr del %s dev %%s" % (case.a if whose == "own" else address),
            "addr add %s dev %%s" % (case.a if whose == "own" else address),
            ("up", "up", False),
        ),
    }[loss]
    r1.cmd_raises("ip " + lose % ifname)
    _, got = topotest.run_and_expect(shown, state, 40, 0.5)
    assert got == state, "zebra has %s as %s" % (ifname, got)
    left = check("lost")
    assert left and left != set(routes), "the kernel keeps %s" % left
    r1.cmd_raises("ip " + back % ifname)
    state = ("up", "up", True)
    _, got = topotest.run_and_expect(shown, state, 40, 0.5)
    assert got == state, "zebra has %s as %s" % (ifname, got)
    assert check("back") == left

    for step in range(1, case.steps + 1):
        r1.cmd_raises("ip route del blackhole 10.79.%d.%d/32" % (number, step))
    for name in (other, bare):
        r1.cmd_raises("ip link del %s" % name)
    for ident in (objects[2], objects[2] - 10):
        r1.cmd_raises("ip nexthop del id %d" % ident)
    case.done()


@BOTH
@pytest.mark.parametrize("before,after", [(100, 200), (200, 100)])
def test_route_metric_changed(tgen, af, before, after):
    """The address has no route of its own in the kernel. The one added by hand
    gets another metric: the new route is added before the old one is deleted,
    and a static route through the subnet is installed all along."""
    case = Case(tgen, af)
    subnet = str(ipaddress.ip_interface(case.a).network)
    family = "ip" if af == 4 else "ipv6"
    case.add(case.a, "noprefixroute")
    case.ip("route add %s dev %s metric %d" % (subnet, case.ifname, before))
    case.check("route added", case.a)
    static_model.lines_ok(case.r1, "%s route %s %s" % (family, case.far, case.gateway))

    def metrics():
        "Of the connected routes of the subnet, and whether the static one is in"
        shown = json.loads(case.r1.vtysh_cmd("show %s route json" % family))
        return (
            sorted(
                entry["metric"]
                for entry in shown.get(subnet, [])
                if entry["protocol"] == "connected"
            ),
            any(entry.get("installed") for entry in shown.get(case.far, [])),
        )

    def expect(step, *want):
        _, got = topotest.run_and_expect(metrics, (sorted(want), True), 40, 0.5)
        if got != (sorted(want), True):
            case.wrong.append(
                "%s: connected by %s, the static route is %s"
                % (step, got[0], "installed" if got[1] else "not installed")
            )

    expect("route added", before)
    case.ip("route add %s dev %s metric %d" % (subnet, case.ifname, after))
    expect("new route added", before, after)
    case.ip("route del %s dev %s metric %d" % (subnet, case.ifname, before))
    expect("old route deleted", after)
    case.check("old route deleted", case.a)
    static_model.lines_ok(
        case.r1, "no %s route %s %s" % (family, case.far, case.gateway)
    )
    case.ip("route del %s dev %s metric %d" % (subnet, case.ifname, after))
    case.check("new route deleted", case.a)
    case.done()


def test_two_prefix_lengths(tgen):
    "An address with two prefix lengths has one local route until both are gone."
    # IPv6 takes an address once
    case = Case(tgen, 4)
    alone = case.a.split("/")[0] + "/32"
    case.add(case.a)
    case.add(alone)
    case.check("both added", case.a, alone)
    case.delete(alone)
    case.check("the longer one removed", case.a)
    case.delete(case.a)
    case.check("both removed")
    case.done()


def test_duplicate_address_detection(tgen):
    "Both come in one commit on an interface that looks for duplicates first."
    case = Case(tgen, 6, create=False)
    case.r1.cmd_raises("ip link add %s type veth peer name peer6" % case.ifname)
    case.r1.cmd_raises("sysctl -w net.ipv6.conf.%s.accept_dad=1" % case.ifname)
    case.r1.cmd_raises("sysctl -w net.ipv6.conf.%s.dad_transmits=1" % case.ifname)
    case.r1.cmd_raises("ip link set peer6 up")
    case.r1.cmd_raises("ip link set %s up" % case.ifname)
    case.one_commit(case.line(case.a), case.line(case.b))
    case.check("both in one commit", case.a, case.b)
    case.done()


def another_interface(case):
    "One more interface, a veth that is down."
    name = case.ifname + "x"
    case.r1.cmd_raises("ip link add %s type veth peer name %sp" % (name, name))
    case.r1.cmd_raises("ip link set %sp up" % name)
    return name


@pytest.mark.parametrize("af,state", [(4, "down"), (6, "tentative")])
def test_route_beside_unusable_address(tgen, af, state):
    """Another interface has an address of the subnet that is not usable. The
    route added by hand for the address without one is the connected route."""
    case = Case(tgen, af)
    subnet = str(ipaddress.ip_interface(case.a).network)
    other = another_interface(case)
    if state == "tentative":
        # it looks for duplicates for longer than the test runs
        sysctl = "sysctl -w net.ipv6.conf.%s." % other
        case.r1.cmd_raises(sysctl + "accept_dad=1")
        case.r1.cmd_raises(sysctl + "dad_transmits=1000")
        case.r1.cmd_raises("ip link set %s up" % other)
    case.ip("addr add %s dev %s" % (case.b, other))
    case.add(case.a, "noprefixroute")
    case.ip("route add %s dev %s metric 100" % (subnet, case.ifname))
    case.check("route added", case.a)
    case.ip("route del %s dev %s metric 100" % (subnet, case.ifname))
    case.check("route deleted", case.a)
    case.r1.cmd_raises("ip link del %s" % other)
    case.done()


def test_route_over_two_interfaces(tgen):
    """The address has no route of its own in the kernel. A route over its
    interface and another one is the kernel's, and goes when that deletes it."""
    # the kernel takes no such route for IPv6
    case = Case(tgen, 4)
    subnet = str(ipaddress.ip_interface(case.a).network)
    other = another_interface(case)
    case.r1.cmd_raises("ip link set %s up" % other)
    case.add(case.a, "noprefixroute")
    route = "%s metric 100 nexthop dev %s nexthop dev %s" % (
        subnet,
        case.ifname,
        other,
    )

    def expect(step, want):
        def shown():
            entries = json.loads(case.r1.vtysh_cmd("show ip route json")).get(
                subnet, []
            )
            return [
                (
                    entry["protocol"],
                    sorted(hop.get("interfaceName") for hop in entry["nexthops"]),
                )
                for entry in entries
            ]

        _, got = topotest.run_and_expect(shown, want, 40, 0.5)
        if got != want:
            case.wrong.append("%s: %s, not %s" % (step, got, want))

    both = [("kernel", sorted([case.ifname, other]))]
    case.ip("route add " + route)
    expect("route added", both)
    case.ip("route del " + route)
    expect("route deleted", [])
    case.ip("route add %s dev %s metric 100" % (subnet, case.ifname))
    expect("route over one added", [("connected", [case.ifname])])
    case.ip("route replace " + route)
    expect("replaced by one over both", both)
    case.ip("route del " + route)
    expect("that is deleted", [])
    case.r1.cmd_raises("ip link del %s" % other)
    case.done()


@BOTH
def test_link_down_while_route_waits(tgen, af):
    """The link goes down and comes up before zebra's queue comes to a route the
    kernel told of. The kernel has dropped it, and tells nothing."""
    case = Case(tgen, af)
    subnet = str(ipaddress.ip_interface(case.a).network)
    case.add(case.a, "noprefixroute")
    case.check("address added", case.a)

    def link_is(state):
        def shown():
            text = case.r1.vtysh_cmd("show interface %s json" % case.ifname)
            return json.loads(text)[case.ifname]["administrativeStatus"]

        case.r1.cmd_raises("ip link set %s %s" % (case.ifname, state))
        _, got = topotest.run_and_expect(shown, state, 40, 0.5)
        assert got == state, "zebra takes %s for %s" % (case.ifname, got)

    case.r1.vtysh_cmd("zebra test metaq disable")
    try:
        case.ip("route add %s dev %s metric 100" % (subnet, case.ifname))
        link_is("down")
        link_is("up")
    finally:
        case.r1.vtysh_cmd("no zebra test metaq disable")
    case.check("the queue goes on", case.a)
    case.done()


@BOTH
@pytest.mark.parametrize("number", [1, 2])
def test_static_route(tgen, af, number):
    "A static route through the subnet is installed, with one address and with two."
    case = Case(tgen, af)
    addresses = [case.a, case.b][:number]
    case.one_commit(*[case.line(address) for address in addresses])
    ok, got = topotest.run_and_expect(
        functools.partial(case.has, addresses), None, count=40, wait=0.5
    )
    assert ok, "the kernel has %s" % got
    family = "ip" if af == 4 else "ipv6"
    static_model.lines_ok(case.r1, "%s route %s %s" % (family, case.far, case.gateway))

    def installed():
        shown = json.loads(
            case.r1.vtysh_cmd("show %s route %s json" % (family, case.far))
        )
        entries = shown.get(case.far, [])
        return None if any(e.get("installed") for e in entries) else entries

    got = retry(retry_timeout=10, retry_sleep=0.5)(installed)()
    assert got is None, "the static route through %s is not installed: %s" % (
        case.gateway,
        got or "zebra has none",
    )


@BOTH
@pytest.mark.parametrize("graceful", [False, True])
def test_zebra_restarts(tgen, af, graceful):
    """zebra restarts with both in the kernel, configured and not configured.
    On a third interface the first address goes and comes back, on a fourth the
    second goes, while zebra is away."""
    kernel, configured, back, gone = (Case(tgen, af) for _ in range(4))
    for case in (kernel, back, gone):
        case.add(case.a)
        case.add(case.b)
    configured.one_commit(configured.line(configured.a), configured.line(configured.b))
    for case in (kernel, configured, back, gone):
        case.check("before", case.a, case.b)
        # what was wrong before is for the other cases
        case.wrong = []

    net = kernel.r1.net
    net.killRouterDaemons(["zebra"])
    back.delete(back.a)
    back.add(back.a)
    gone.delete(gone.b)
    options = net.daemons_options["zebra"]
    try:
        if graceful:
            net.daemons_options["zebra"] = options + " -K10"
        error = net.startRouterDaemons(["zebra"], replay_config=False)
    finally:
        net.daemons_options["zebra"] = options
    assert error == "", "starting zebra: %s" % error
    kernel.check("restarted, in the kernel", kernel.a, kernel.b)
    configured.check("restarted, configured", configured.a, configured.b)
    back.check("restarted, one came back", back.a, back.b)
    gone.check("restarted, one is gone", gone.a)
    kernel.wrong += configured.wrong + back.wrong + gone.wrong
    kernel.done()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
