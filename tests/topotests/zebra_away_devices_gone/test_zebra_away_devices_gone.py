#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An address, an interface and a VRF that go while no zebra runs. The next zebra
never had them and takes nothing back: it names what there is, and each daemon ends
the rest.

r1 has an instance in RED with a session to r2, the addresses OWN and OWN6 on the interface
"goes" in RED, and a static route over that interface. r2 announces VIA_OWN with the
next hop OWN, which r1 refuses while it is its own, and VIA_OTHER with a next hop
nobody has. ospfd has an instance in RED on the interface to r2. The other daemons of r1
have no configuration: they know the VRFs as well, and one that keeps an old RED ends
when a new one comes with another number.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.ospfd, pytest.mark.staticd]

OWN, OWN6 = "10.1.0.77", "2001:db8:77::1"
VIA_OWN, VIA_OTHER = "203.0.113.0/24", "198.51.100.0/24"
PEER = "10.1.0.2"
STATIC = "192.0.2.1/32"
NO_INTERFACE = "interface does not exist in specified vrf"
NO_VRF = "VRF not known"
OTHERS = ["bfdd", "isisd", "ospf6d", "ospfd", "pbrd", "pimd", "vrrpd"]


def add_vrf(node, vrf, table):
    node.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    node.cmd_raises("ip link set %s up" % vrf)


def add_addresses(node):
    node.cmd_raises("ip address add %s/32 dev goes" % OWN)
    node.cmd_raises("ip address add %s/128 dev goes nodad" % OWN6)


def add_goes(node):
    node.cmd_raises("ip link add goes type dummy")
    node.cmd_raises("ip link set goes master RED up")
    add_addresses(node)


@pytest.fixture(scope="module")
def r1(request):
    def topology(tgen):
        switch = tgen.add_switch("s1")
        switch.add_link(tgen.add_router("r1"))
        switch.add_link(tgen.add_router("r2"))

    tgen = Topogen(topology, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    add_vrf(r1, "RED", 10)
    r1.cmd_raises("ip link set r1-eth0 master RED")
    add_goes(r1)
    r1.load_frr_config(extra_daemons=[("bgpd", "--model"), "staticd"] + OTHERS)
    r2.load_frr_config(extra_daemons=[("bgpd", "--model"), "staticd"])
    tgen.start_router()
    yield r1
    tgen.stop_topology()


def expect(fn, *args):
    "Run fn(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=60, wait=1)
    assert result is None, result


def check_routes(r1, wanted):
    "The instance has a session with r2 and the routes wanted, each a valid one."
    summary = r1.vtysh_cmd("show bgp vrf RED ipv4 unicast summary json", isjson=True)
    state = summary.get("peers", {}).get(PEER, {}).get("state")
    if state != "Established":
        return "the session is %s" % state
    table = r1.vtysh_cmd("show bgp vrf RED ipv4 unicast json", isjson=True)
    found = {
        prefix
        for prefix, paths in table.get("routes", {}).items()
        if paths and paths[0].get("valid")
    }
    return None if found == wanted else "routes %s, not %s" % (found, wanted)


def check_own(r1, present, addresses=(OWN, OWN6)):
    "The instance has the addresses as the node's, or none of them. No JSON there."
    out = r1.vtysh_cmd("show bgp vrf RED martian next-hop")
    wrong = [a for a in addresses if ("addr: %s," % a in out) != present]
    if not wrong:
        return None
    word = "missing" if present else "still there"
    return "bgpd: %s %s: %s" % (", ".join(wrong), word, out)


def number_of(r1, vrf):
    "The number of a VRF is the index of its device."
    return json.loads(r1.cmd_raises("ip -j link show dev %s" % vrf))[0]["ifindex"]


def check_bgpd_vrf(r1, number):
    "The instance has the VRF by its number, or has none."
    vrf = r1.vtysh_cmd("show bgp vrfs json", isjson=True).get("vrfs", {}).get("RED", {})
    found = vrf.get("vrfId", -1)
    return None if (found if found > 0 else None) == number else "bgpd: %s" % vrf


def check_ospfd(r1, number):
    "The instance runs in the VRF of that number on the interface to r2, or has no VRF."
    vrf = r1.vtysh_cmd("show ip ospf vrf RED json", isjson=True)
    vrf = vrf.get("RED", vrf)
    interfaces = r1.vtysh_cmd("show ip ospf vrf RED interface json", isjson=True)
    interfaces = interfaces.get("RED", interfaces).get("interfaces", {})
    found = vrf.get("vrfId", -1)
    found = found if 0 < found < 0xFFFFFFFF else None
    if found == number and ("r1-eth0" in interfaces) == (number is not None):
        return None
    return "ospfd: VRF %s, interfaces %s" % (vrf.get("vrfId"), list(interfaces))


def check_static(r1, reason):
    "Why staticd does not use the route, None: it does."
    out = r1.vtysh_cmd("show static routes vrf RED json", isjson=True)
    for route in out.get("RED", {}).get("routes", []):
        if route["prefix"] == STATIC:
            nexthop = route["paths"][0]["nexthops"][0]
            if nexthop.get("active") and reason is None:
                return None
            if reason is not None and nexthop.get("reasonInactive") == reason:
                return None
            return "staticd: %s" % nexthop
    return "staticd: %s" % out


def while_zebra_is_away(r1, *commands):
    r1.killDaemons(["zebra"])
    for command in commands:
        r1.cmd_raises(command)
    r1.startDaemons(["zebra"])


def test_the_start(r1):
    expect(check_own, r1, True)
    expect(check_routes, r1, {VIA_OTHER})
    expect(check_static, r1, None)
    expect(check_ospfd, r1, number_of(r1, "RED"))


def test_all_stays(r1):
    "Nothing goes: nothing ends, the session with r2 neither."
    before = r1.vtysh_cmd("show bgp vrf RED neighbors %s json" % PEER, isjson=True)
    while_zebra_is_away(r1)
    expect(check_static, r1, None)
    expect(check_own, r1, True)
    expect(check_routes, r1, {VIA_OTHER})
    after = r1.vtysh_cmd("show bgp vrf RED neighbors %s json" % PEER, isjson=True)
    assert (
        after[PEER]["connectionsDropped"] == before[PEER]["connectionsDropped"]
    ), "the session did not stay"


def test_an_address_goes(r1):
    "The one of each family, one behind the other. The interface stays."
    while_zebra_is_away(r1, "ip address del %s/128 dev goes" % OWN6)
    expect(check_own, r1, False, [OWN6])
    expect(check_own, r1, True, [OWN])
    while_zebra_is_away(r1, "ip address del %s/32 dev goes" % OWN)
    expect(check_own, r1, False)
    r1.vtysh_cmd("clear bgp vrf RED *")
    expect(check_routes, r1, {VIA_OTHER, VIA_OWN})
    expect(check_static, r1, None)

    add_addresses(r1)
    expect(check_own, r1, True)


def test_an_interface_moves(r1):
    "Out of RED: it is another one's, with its IPv4 address. The kernel drops the other."
    while_zebra_is_away(r1, "ip link set goes nomaster")
    expect(check_static, r1, NO_INTERFACE)
    expect(check_own, r1, False)

    r1.cmd_raises("ip link set goes master RED")
    expect(check_static, r1, None)
    expect(check_own, r1, True, [OWN])


def test_an_interface_goes(r1):
    while_zebra_is_away(r1, "ip link del goes")
    expect(check_static, r1, NO_INTERFACE)
    expect(check_own, r1, False)
    r1.vtysh_cmd("clear bgp vrf RED *")
    expect(check_routes, r1, {VIA_OTHER, VIA_OWN})

    add_goes(r1)
    expect(check_static, r1, None)
    expect(check_own, r1, True)


def test_a_vrf_goes(r1):
    "Its interfaces are the default VRF's now."
    while_zebra_is_away(r1, "ip link del RED")
    expect(check_bgpd_vrf, r1, None)
    expect(check_static, r1, NO_VRF)
    expect(check_ospfd, r1, None)


def test_the_vrf_is_back(r1):
    "With another number: every daemon takes it, and none ends at the old one."
    add_vrf(r1, "RED", 31)
    r1.cmd_raises("ip link set r1-eth0 master RED")
    r1.cmd_raises("ip link set goes master RED")
    number = number_of(r1, "RED")
    expect(check_bgpd_vrf, r1, number)
    expect(check_own, r1, True, [OWN])
    expect(check_routes, r1, {VIA_OTHER})
    expect(check_static, r1, None)
    expect(check_ospfd, r1, number)
    assert not r1.daemons_not_running(), "a daemon has ended"


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
