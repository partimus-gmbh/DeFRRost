#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Which of the MAC/IP routes of an address a VTEP sends over, when the address
has moved and the leaf it left has not withdrawn its route: the newer one alone
(RFC 9135 sections 7.1 to 7.3).

      +-----+  s2  +----+
      | r1  +------+ ce |
      +--+--+      +----+
         | s1
       leaves   (../bgp_evpn_prefix_gateway/route_speaker.py)

r1 is a VTEP of AS 65000 with the tenant vrf-blue (L3VNI 2234) and no bridge
domain. vrf-red imports the routes of vrf-blue and sends to their VTEPs itself
(evpn-route-next-hop direct). "leaves" speaks for the leaves
a, b and c (VTEPs 10.100.0.11, .12, .13) over one iBGP session. Each leaf has
a route distinguisher of its own, so each of its routes is a path of its own.

ce (AS 65010) is a neighbor of vrf-blue. r1 sends it all paths (add-path).

Every test has an address of its own in both families. Behind the routes of a
test the leaves send a route of another address: when r1 has that, it has read
all before it.
"""

import os
import platform
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

from address_moved_common import (
    Address,
    FAMILIES,
    L2VNI,
    L3VNI,
    MACS,
    RMAC,
    SEGMENT,
    TABLES,
    VTEP,
    l3_devices,
    leaves_start,
    leaves_stop,
    neighbor_paths,
    paths_of,
    send,
    show,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


def build_topo(tgen):
    "Build function"
    for name in ("r1", "ce"):
        tgen.add_router(name)
    tgen.add_host("leaves", "10.0.0.100/24", "via 10.0.0.1")
    fabric, tenant = tgen.add_switch("s1"), tgen.add_switch("s2")
    fabric.add_link(tgen.gears["r1"])
    fabric.add_link(tgen.gears["leaves"])
    tenant.add_link(tgen.gears["r1"])
    tenant.add_link(tgen.gears["ce"])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    if topotest.version_cmp(platform.release(), "4.18") < 0:
        pytest.skip("EVPN needs kernel 4.18")

    l3_devices(tgen.gears["r1"])
    tgen.gears["r1"].cmd_raises("ip link set dev r1-eth1 master vrf-blue")
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()

    leaves_start(tgen)


def teardown_module(_mod):
    "Teardown the pytest environment"
    leaves_stop()
    get_topogen().stop_topology()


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
        send(line)
        line["routes"] = [{"type": "evi", "esi": SEGMENT, "l2vni": L2VNI}]
        send(line)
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
    address.announce("b", 3, static=True)
    address.expect("ab", "two static routes, one of them with a number")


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
        net = address.net(family)
        for table in TABLES:
            paths = paths_of(family, net, table)
            for leaf, outdated in (("a", True), ("b", None)):
                assert paths[leaf].get("valid"), "%s in %s" % (leaf, table)
                got = paths[leaf].get("outdated")
                assert got == outdated, "%s in %s: %s" % (leaf, table, got)
            reason = paths["b"]["bestpath"].get("selectionReason")
            assert reason == "EVPN MAC mobility", "%s: %s" % (table, reason)
        vpn = show("show bgp %s vpn %s" % (family, net))
        paths = [path for rd in vpn.values() for path in rd["paths"]]
        marks = sorted(bool(path.get("outdated")) for path in paths)
        assert marks == [False, True], "the VPN table has %s" % marks
    address.withdraw("b")
    address.expect("a", "b has withdrawn its route")
    for table in TABLES:
        path = paths_of("ipv4", address.net("ipv4"), table)["a"]
        assert "outdated" not in path, "%s: %s" % (table, path)


def test_neighbor_with_all_paths(address):
    """A neighbor of the tenant that gets all paths gets those that are up to date,
    and the withdrawal of one when it is not any more."""
    net = address.net("ipv4")

    def expect(count, what):
        topotest.expect_within(lambda: neighbor_paths(net), count, 10, what)

    address.announce("a", 4)
    address.announce("b", 4)
    address.expect("ab", "two routes with the number 4")
    expect(2, "ce, two equal routes")
    address.announce("b", 5)
    address.expect("b", "it moved to b")
    expect(1, "ce, the route of a is outdated")
    address.announce("a", 5)
    address.expect("ab", "two routes with the number 5")
    expect(2, "ce, both count again")
    address.announce("c", 6)
    address.expect("c", "it moved to c")
    expect(1, "ce, those of a and b are outdated")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
