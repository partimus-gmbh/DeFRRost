#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Which of the MAC/IP routes of an address a VTEP sends over, when the address
has moved and the leaf it left has not withdrawn its route: the newer one alone
(RFC 9135 sections 7.1 to 7.3).

      +-----+
      | r1  |
      +--+--+
         | s1
       leaves   (../bgp_evpn_prefix_gateway/route_speaker.py)

r1 is a VTEP of AS 65000 with the tenant vrf-blue (L3VNI 2234) and no bridge
domain. vrf-red imports the routes of vrf-blue and sends to their VTEPs itself
(evpn-route-next-hop direct). "leaves" speaks for the leaves
a, b and c (VTEPs 10.100.0.11, .12, .13) over one iBGP session. Each leaf has
a route distinguisher of its own, so each of its routes is a path of its own.

Every test has an address of its own in both families. Behind the routes of a
test the leaves send a route of another address: when r1 has that, it has read
all before it.
"""

import json
import os
import platform
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SPEAKER = os.path.join(CWD, "../bgp_evpn_prefix_gateway/route_speaker.py")
L3VNI = 2234
L2VNI = 100
VTEP = {"a": "10.100.0.11", "b": "10.100.0.12", "c": "10.100.0.13"}
RMAC = {"a": "02:00:00:00:0a:01", "b": "02:00:00:00:0b:01", "c": "02:00:00:00:0c:01"}
SEGMENT = "03443839ffff01000001"
FAMILIES = ("ipv4", "ipv6")
TABLES = ("vrf-blue", "vrf-red")
MACS = ("02:00:00:00:01:01", "02:00:00:00:01:02")

_speaker = []
_marks = iter(range(1, 250))


def build_topo(tgen):
    "Build function"
    tgen.add_router("r1")
    tgen.add_host("leaves", "10.0.0.100/24", "via 10.0.0.1")
    fabric = tgen.add_switch("s1")
    for node in ("r1", "leaves"):
        fabric.add_link(tgen.gears[node])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    if topotest.version_cmp(platform.release(), "4.18") < 0:
        pytest.skip("EVPN needs kernel 4.18")

    tgen.net["r1"].cmd_raises(
        """
ip link add vrf-blue type vrf table 10
ip link set dev vrf-blue up
ip link add vrf-red type vrf table 20
ip link set dev vrf-red up
ip link add br2234 address 52:54:00:00:01:ba type bridge stp_state 0
ip link set dev br2234 master vrf-blue
ip link add vxlan2234 type vxlan id 2234 dstport 4789 local 10.100.0.1 nolearning
ip link set dev vxlan2234 master br2234
ip link set dev br2234 up
ip link set dev vxlan2234 up
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1
"""
    )
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()

    leaves = tgen.gears["leaves"]
    logdir = os.path.join(leaves.logdir, "leaves")
    os.makedirs(logdir, exist_ok=True)
    _speaker.append(
        leaves.popen(
            ["python3", SPEAKER, "10.0.0.100", "10.0.0.1", "65000", "65000"],
            stdin=subprocess.PIPE,
            stdout=open(os.path.join(logdir, "speaker.log"), "a"),
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    )


def teardown_module(_mod):
    "Teardown the pytest environment"
    for process in _speaker:
        process.terminate()
        process.wait()
    _speaker.clear()
    get_topogen().stop_topology()


def _send(line):
    process = _speaker[0]
    assert process.poll() is None, "the session of the leaves is gone"
    process.stdin.write(json.dumps(line) + "\n")
    process.stdin.flush()


def _show(command):
    return json.loads(get_topogen().gears["r1"].vtysh_cmd(command + " json"))


def _net(family, last):
    if family == "ipv4":
        return "10.20.0.%d/32" % last
    return "2001:db8:20::%x/128" % last


def _paths(family, net, table):
    "The paths of net in table, by the leaf they go to."
    leaf_of = {vtep: leaf for leaf, vtep in VTEP.items()}
    found = {}
    for path in _show("show bgp vrf %s %s unicast %s" % (table, family, net)).get(
        "paths", []
    ):
        for hop in path["nexthops"]:
            address = hop["ip"].replace("::ffff:", "")
            if address in leaf_of:
                found[leaf_of[address]] = path
    return found


def _used(path):
    return bool(path.get("bestpath", {}).get("overall") or path.get("multipath"))


def _kernel(family, net, table):
    "The leaves the kernel sends to for net."
    leaf_of = {vtep: leaf for leaf, vtep in VTEP.items()}
    rows = json.loads(
        get_topogen()
        .gears["r1"]
        .cmd_raises("ip -%s -j route show vrf %s %s" % (family[-1], table, net))
        or "[]"
    )
    hops = [hop for row in rows for hop in row.get("nexthops", [row])]
    vias = [hop.get("gateway") or hop.get("via", {}).get("host", "") for hop in hops]
    return "".join(sorted(leaf_of.get(via.replace("::ffff:", ""), "?") for via in vias))


class Address:
    "An address of vrf-blue in both families, and what the leaves say of it."

    def __init__(self, last):
        self.last = last
        self.sent = {}

    def _routes(self, mac, esi, kind):
        for family in FAMILIES:
            net = _net(family, self.last)
            if kind == "prefix":
                yield {"type": "prefix", "prefix": net, "l3vni": L3VNI}
                continue
            route = {"type": "mac-ip", "mac": mac, "ip": net.split("/")[0]}
            route.update({"l2vni": L2VNI, "l3vni": L3VNI})
            if esi:
                route["esi"] = esi
            yield route

    def announce(self, leaf, number=None, mac=MACS[0], esi=None, kind="mac-ip", **more):
        "leaf has the address with this number of MAC Mobility."
        if leaf in self.sent and self.sent[leaf][0].get("mac") != mac:
            self.withdraw(leaf)
        routes = list(self._routes(mac, esi, kind))
        line = {"rd": VTEP[leaf], "vtep": VTEP[leaf], "rmac": RMAC[leaf]}
        line.update({"rts": [L2VNI, L3VNI], "routes": routes})
        if number is not None:
            line["mobility"] = number
        line.update({name.replace("_", "-"): value for name, value in more.items()})
        _send(line)
        self.sent[leaf] = routes

    def withdraw(self, leaf):
        "leaf has the address no more."
        _send({"withdraw": True, "rd": VTEP[leaf], "routes": self.sent.pop(leaf)})

    def expect(self, leaves, what, tables=TABLES, kernel=True):
        """Of the paths that are there bgpd uses those to leaves and no other, and
        the kernel sends there."""
        self._all_read(what)
        want = {}
        for table in tables:
            for family in FAMILIES:
                want["bgpd", table, family] = leaves
                if kernel:
                    want["kernel", table, family] = leaves

        def look():
            got = {}
            for who, table, family in want:
                net = _net(family, self.last)
                if who == "kernel":
                    got[who, table, family] = _kernel(family, net, table)
                    continue
                paths = _paths(family, net, table)
                if sorted(paths) != sorted(self.sent):
                    return "%s has the paths of %s" % (table, sorted(paths))
                got[who, table, family] = "".join(
                    sorted(leaf for leaf in paths if _used(paths[leaf]))
                )
            return got

        topotest.expect_within(look, want, 5, what)

    @staticmethod
    def _all_read(what):
        "All that was sent is read: a route behind it is there."
        mark = "10.21.0.%d" % next(_marks)
        route = {"type": "mac-ip", "mac": MACS[0], "ip": mark}
        route.update({"l2vni": L2VNI, "l3vni": L3VNI})
        line = {"rd": VTEP["c"], "vtep": VTEP["c"], "rmac": RMAC["c"]}
        line.update({"rts": [L3VNI], "routes": [route]})
        _send(line)
        topotest.expect_within(
            lambda: sorted(_paths("ipv4", mark + "/32", "vrf-red")),
            ["c"],
            30,
            what + ", the route behind it",
        )


@pytest.fixture(name="address")
def fixture_address(request):
    "An address that no other test has. Its routes are withdrawn at the end."
    names = [item.nodeid for item in request.session.items]
    address = Address(1 + names.index(request.node.nodeid) % 250)
    yield address
    for leaf in list(address.sent):
        address.withdraw(leaf)


@pytest.fixture(name="segment", scope="module")
def fixture_segment():
    "The leaves a and b are both on a segment."
    for leaf in ("a", "b"):
        line = {"rd": VTEP[leaf], "vtep": VTEP[leaf], "rmac": RMAC[leaf]}
        line.update({"rts": [L2VNI, L3VNI], "esi-label": True})
        line["routes"] = [{"type": "segment", "esi": SEGMENT}]
        _send(line)
        line["routes"] = [{"type": "evi", "esi": SEGMENT, "l2vni": L2VNI}]
        _send(line)
    return SEGMENT


def test_equal_numbers_share(address):
    "Two leaves announce the address with one number: both are used."
    address.announce("a", 4)
    address.announce("b", 4)
    address.expect("ab", "two routes with the number 4")


def test_newer_route_alone(address):
    """The address moves from a to b, to a and to b again. Then b withdraws its
    route, and the older one of a is what there is."""
    address.announce("a", 1)
    address.expect("a", "the first route")
    address.announce("b", 2)
    address.expect("b", "it moved to b")
    address.announce("a", 3)
    address.expect("a", "it moved back to a")
    address.announce("b", 4)
    address.expect("b", "it moved to b again")
    address.withdraw("b")
    address.expect("a", "b has withdrawn its route")


def test_older_route_comes_last(address):
    "The route of the leaf that the address has left arrives behind the newer one."
    address.announce("b", 2)
    address.announce("a", 1)
    address.expect("b", "the older route came last")
    address.announce("c")
    address.expect("b", "one more without a number")
    address.withdraw("b")
    address.expect("a", "the newest has gone")
    address.withdraw("a")
    address.expect("c", "the one without a number is left")


def test_segment_keeps_both_leaves(address, segment):
    """a and b have a segment, and the number of a is behind for a moment. Both
    are used, the route of a third leaf with a number between them is not."""
    address.announce("a", 1, esi=segment)
    address.announce("b", 3, esi=segment)
    # the kernel has the group of the segment
    address.expect("ab", "two leaves of a segment", kernel=False)
    address.announce("c", 2)
    address.expect("ab", "a third leaf, older than b", kernel=False)
    address.announce("c", 4)
    address.expect("c", "it left the segment")
    address.withdraw("c")
    address.expect("ab", "the third leaf has gone", kernel=False)


def test_other_mac_with_higher_number(address):
    "The address moves to another MAC, whose leaf knew the number of before."
    address.announce("a", 32)
    address.announce("b", 33, mac=MACS[1])
    address.expect("b", "the other MAC is newer")
    address.withdraw("b")
    address.expect("a", "the MAC of before counts again")


@pytest.mark.parametrize("number", [None, 0], ids=["no-number", "zero"])
def test_other_mac_starts_at_zero(address, number):
    """The address moves to another MAC, whose leaf did not know the route of
    before: its number says nothing against that, both are used."""
    address.announce("a", 32)
    address.announce("b", number, mac=MACS[1])
    address.expect("ab", "the other MAC starts at 0")
    address.announce("b", 33, mac=MACS[1])
    address.expect("b", "its leaf has heard of the route of before")


def test_static_route_first(address):
    "A static MAC does not move: a higher number of another leaf does not take it."
    address.announce("a", static=True)
    address.announce("b", 5)
    address.expect("a", "a static route and a number")
    address.announce("b", static=True)
    address.expect("ab", "two static routes")


def test_default_gateway_is_not_judged(address):
    "The routes of a default gateway are not compared by their numbers."
    address.announce("a", 1, default_gateway=True)
    address.announce("b", 2, default_gateway=True)
    address.expect("ab", "two default gateways")


def test_immutable_binding_stays(address):
    "An address that is bound to its MAC does not go to another one for a number."
    address.announce("a", 1, immutable=True)
    address.announce("b", 5, mac=MACS[1])
    address.expect("ab", "a binding and another MAC")
    address.announce("c", 2)
    address.expect("bc", "the bound MAC has moved")


def test_other_routes_are_not_judged(address):
    "An IP prefix route of the address is used beside the newer MAC/IP route."
    address.announce("c", kind="prefix")
    address.announce("a", 1)
    address.expect("ac", "a prefix route and a MAC/IP route")
    address.announce("b", 2)
    address.expect("bc", "the address moved")


def test_show_names_the_older_route(address):
    """The path of the older route is valid and says that it is outdated, in each
    table it is copied to. The newer one says what made it the best."""
    address.announce("a", 1)
    address.announce("b", 2)
    address.expect("b", "it moved to b")
    for family in FAMILIES:
        net = _net(family, address.last)
        for table in TABLES:
            paths = _paths(family, net, table)
            for leaf, outdated in (("a", True), ("b", None)):
                assert paths[leaf].get("valid"), "%s in %s" % (leaf, table)
                got = paths[leaf].get("outdated")
                assert got == outdated, "%s in %s: %s" % (leaf, table, got)
            reason = paths["b"]["bestpath"].get("selectionReason")
            assert reason == "EVPN MAC mobility", "%s: %s" % (table, reason)
        vpn = _show("show bgp %s vpn %s" % (family, net))
        paths = [path for rd in vpn.values() for path in rd["paths"]]
        marks = sorted(bool(path.get("outdated")) for path in paths)
        assert marks == [False, True], "the VPN table has %s" % marks
    address.withdraw("b")
    address.expect("a", "b has withdrawn its route")
    for table in TABLES:
        path = _paths("ipv4", _net("ipv4", address.last), table)["a"]
        assert "outdated" not in path, "%s: %s" % (table, path)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
