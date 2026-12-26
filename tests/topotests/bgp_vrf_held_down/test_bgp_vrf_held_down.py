#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A VRF that zebra holds down, because its table is another VRF's: bgpd has no
interface of it and no address until the table is free. When zebra takes the VRF
from bgpd while interfaces are in it, their addresses leave the instance with it.
When the VRF is back without one of them, a next hop of that address is no longer
this node's own. That holds for what zebra takes back in front of the VRF, and for
what an earlier zebra told.

r1 has an instance in RED with a session to r2, and the address OWN on the
interface "moves". r2 announces VIA_OWN with the next hop OWN, which r1 refuses
while it is its own, and VIA_OTHER with a next hop nobody has.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

OWN = "10.1.0.77"
VIA_OWN, VIA_OTHER = "203.0.113.0/24", "198.51.100.0/24"
PEER = "10.1.0.2"


def vrf_device(node, vrf, table):
    node.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    node.cmd_raises("ip link set %s up" % vrf)


@pytest.fixture(scope="module")
def r1(request):
    "r1, where TAKER has the table RED names before zebra starts."

    def topology(tgen):
        switch = tgen.add_switch("s1")
        switch.add_link(tgen.add_router("r1"))
        switch.add_link(tgen.add_router("r2"))

    tgen = Topogen(topology, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    vrf_device(r1, "TAKER", 10)
    vrf_device(r1, "RED", 10)
    r1.cmd_raises("ip link add moves type dummy")
    r1.cmd_raises("ip link set r1-eth0 master RED")
    r1.cmd_raises("ip link set moves master RED up")
    r1.cmd_raises("ip address add %s/32 dev moves" % OWN)
    r1.load_frr_config(extra_daemons=[("bgpd", "--model")])
    r2.load_frr_config(extra_daemons=[("bgpd", "--model"), "staticd"])
    tgen.start_router()
    yield r1
    tgen.stop_topology()


def expect(fn, *args):
    "Run fn(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=60, wait=1)
    assert result is None, result


def check_active(r1, vrf, active):
    "zebra has the VRF, up or held down."
    out = r1.vtysh_cmd("show vrf json", isjson=True)
    if vrf in out and bool(out[vrf].get("active")) == active:
        return None
    return out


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


def check_own(r1):
    "The instance has OWN as an address of the node. The command has no JSON."
    out = r1.vtysh_cmd("show bgp vrf RED martian next-hop")
    return None if "addr: %s," % OWN in out else out


def check_vrf_gone(r1):
    "The instance has no VRF."
    vrf = r1.vtysh_cmd("show bgp vrfs json", isjson=True).get("vrfs", {}).get("RED", {})
    return None if vrf.get("vrfId") == -1 else vrf


def check_vrf_known(r1):
    "The instance has the VRF by its number."
    vrf = r1.vtysh_cmd("show bgp vrfs json", isjson=True).get("vrfs", {}).get("RED", {})
    return None if vrf.get("vrfId", -1) > 0 else vrf


def test_no_address_while_held_down(r1):
    "bgpd knows the VRF, and none of its addresses."
    expect(check_active, r1, "RED", False)
    expect(check_vrf_known, r1)
    assert check_own(r1) is not None


def test_the_address_is_the_nodes_own(r1):
    "The table is free: the interfaces come with their addresses, and the session."
    r1.cmd_raises("ip link del TAKER")
    expect(check_active, r1, "RED", True)
    expect(check_own, r1)
    expect(check_routes, r1, {VIA_OTHER})


def test_the_address_left_with_the_vrf(r1):
    """The device of RED takes another name, which takes RED from bgpd with both
    interfaces in it. One of them is elsewhere when RED is back."""
    r1.cmd_raises("ip link set RED down")
    r1.cmd_raises("ip link set RED name GONE")
    r1.cmd_raises("ip link set GONE up")
    expect(check_active, r1, "GONE", True)
    expect(check_vrf_gone, r1)

    r1.cmd_raises("ip link set moves nomaster")
    r1.cmd_raises("ip link del GONE")
    vrf_device(r1, "RED", 30)
    r1.cmd_raises("ip link set r1-eth0 master RED")
    expect(check_active, r1, "RED", True)
    expect(check_routes, r1, {VIA_OTHER, VIA_OWN})


def test_the_address_is_the_nodes_own_again(r1):
    "The interface is back in RED: what bgpd forgot it learns again."
    r1.cmd_raises("ip link set moves master RED")
    r1.vtysh_cmd("clear bgp vrf RED *")
    expect(check_routes, r1, {VIA_OTHER})

    r1.cmd_raises("ip address del %s/32 dev moves" % OWN)
    r1.vtysh_cmd("clear bgp vrf RED *")
    expect(check_routes, r1, {VIA_OTHER, VIA_OWN})


def check_bgpd_said_hello(r1):
    "Both sessions of bgpd are at the new zebra, which has named its VRFs to them."
    clients = r1.vtysh_cmd("show zebra client json", isjson=True)
    return None if len(clients.get("bgp", [])) == 2 else list(clients)


def test_the_address_left_while_zebra_was_away(r1):
    """zebra ends, and the interface leaves RED. The next zebra knows nothing of it
    in RED and takes back no address there: what the last one told goes with the
    VRF."""
    r1.cmd_raises("ip address add %s/32 dev moves" % OWN)
    expect(check_own, r1)
    r1.vtysh_cmd("clear bgp vrf RED *")
    expect(check_routes, r1, {VIA_OTHER})

    r1.killDaemons(["zebra"])
    r1.cmd_raises("ip link set moves nomaster")
    r1.startDaemons(["zebra"])
    expect(check_active, r1, "RED", True)
    # the VRF goes behind that, by a message and not by an inventory without it
    expect(check_bgpd_said_hello, r1)
    r1.cmd_raises("ip link del RED")
    expect(check_vrf_gone, r1)

    vrf_device(r1, "RED", 31)
    r1.cmd_raises("ip link set r1-eth0 master RED")
    expect(check_active, r1, "RED", True)
    expect(check_routes, r1, {VIA_OTHER, VIA_OWN})


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
