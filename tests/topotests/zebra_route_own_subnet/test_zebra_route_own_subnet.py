#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A route for a subnet that is connected on one device, by a gateway in that
subnet over another device. The connected route goes before it as long as there
is one. Its next hop is looked at again when its own device comes, so the route
takes over when the address of the connected one goes.

r1 has the subnets on r1-eth0. The static routes go over r1-eth1 and are
configured while that is down. OSPF, BGP and IS-IS have theirs over r1-eth2 and
r1-eth3, which are unnumbered, and see them go down and come back.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok, typed_merge
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.isisd,
    pytest.mark.ospfd,
    pytest.mark.staticd,
]

# the subnet, its address on r1-eth0, the gateway, whether that is on link, and
# what the kernel has the route go over at the end
CASES = {
    "on link, IPv4": ("10.0.1.0/24", "10.0.1.1/24", "10.0.1.9", True, "r1-eth1"),
    "on link, IPv6": (
        "2001:db8:1::/64",
        "2001:db8:1::1/64",
        "2001:db8:1::9",
        True,
        "r1-eth1",
    ),
    "in a wider subnet, IPv4": (
        "10.20.2.0/24",
        "10.20.2.1/24",
        "10.20.2.9",
        False,
        "r1-eth1",
    ),
    "in a wider subnet, IPv6": (
        "2001:db8:20:2::/64",
        "2001:db8:20:2::1/64",
        "2001:db8:20:2::9",
        False,
        "r1-eth1",
    ),
    "nowhere else, IPv4": ("10.0.3.0/24", "10.0.3.1/24", "10.0.3.9", False, None),
    "nowhere else, IPv6": (
        "2001:db8:3::/64",
        "2001:db8:3::1/64",
        "2001:db8:3::9",
        False,
        None,
    ),
}

# the subnet, its address on r1-eth0, the device that the route goes over
PROTOCOLS = {
    "ospf": ("10.30.0.0/24", "10.30.0.1/24", "r1-eth2"),
    "isis": ("10.50.0.0/24", "10.50.0.1/24", "r1-eth3"),
    "bgp": ("10.60.0.0/24", "10.60.0.1/24", "r1-eth2"),
}


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    for link in range(2):
        tgen.add_switch("s%d" % link).add_link(r1)
    for link in range(2):
        unnumbered = tgen.add_switch("s%d" % (2 + link))
        unnumbered.add_link(r1)
        unnumbered.add_link(r2)
        tgen.add_switch("s%d" % (4 + link)).add_link(r2)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture
def r1():
    return get_topogen().gears["r1"]


def _option(prefix):
    return "-6" if ":" in prefix else "-4"


def _routes(router, prefix):
    command = "show %s route %s json" % ("ipv6" if ":" in prefix else "ip", prefix)
    shown = router.vtysh_cmd(command, isjson=True).get(prefix, [])
    return {route["protocol"]: route for route in shown}


def _kernel(router, prefix):
    "The device of the route in the kernel, None: there is none"
    shown = json.loads(
        router.cmd_raises("ip %s -j route show %s" % (_option(prefix), prefix))
    )
    # the next hop of an object stands apart with IPv6
    hops = [hop for route in shown for hop in route.get("nexthops", [route])]
    return hops[0]["dev"] if hops else None


def _expect(func, want, what):
    _, have = topotest.run_and_expect(func, want, count=40, wait=0.5)
    assert have == want, "%s: %s, not %s" % (what, have, want)


def _operative(router, device, want):
    def state():
        shown = router.vtysh_cmd("show interface %s json" % device, isjson=True)
        return shown[device].get("operationalStatus", "down")

    _expect(state, want, device)


def _address_goes(router, prefix, address):
    router.cmd_raises("ip addr del %s dev r1-eth0" % address)
    _expect(lambda: "connected" in _routes(router, prefix), False, prefix)


def test_static_routes_come_while_their_link_is_down(r1):
    r1.cmd_raises("sysctl -w net.ipv6.conf.r1-eth1.keep_addr_on_down=1")
    r1.cmd_raises("ip link set r1-eth1 down")
    _operative(r1, "r1-eth1", "down")
    routes = [
        {
            "prefix": prefix,
            "gateway-on-interface": [
                {"address": gateway, "interface": "r1-eth1", "onlink": on_link}
            ],
        }
        for prefix, _, gateway, on_link, _ in CASES.values()
    ]
    edits_ok(
        r1,
        [typed_merge(r1, "default", {"frr-static:static-routes": {"route": routes}})],
    )
    for prefix, _, _, _, _ in CASES.values():
        _expect(lambda: set(_routes(r1, prefix)), {"connected", "static"}, prefix)

    r1.cmd_raises("ip link set r1-eth1 up")
    _operative(r1, "r1-eth1", "up")
    for prefix in ("10.20.0.0/16", "2001:db8:20::/48"):
        _expect(lambda: "connected" in _routes(r1, prefix), True, prefix)


@pytest.mark.parametrize("case", CASES)
def test_the_connected_route_goes(r1, case):
    prefix, address, _, _, device = CASES[case]
    _address_goes(r1, prefix, address)
    _expect(lambda: _kernel(r1, prefix), device, "%s, the kernel" % prefix)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_a_protocol_has_the_route(r1, protocol):
    prefix, address, device = PROTOCOLS[protocol]

    def both():
        return {"connected", protocol} - set(_routes(r1, prefix))

    _expect(both, set(), "%s, not there" % prefix)
    r1.cmd_raises("ip link set %s down" % device)
    _expect(both, {protocol}, "%s, not there" % prefix)
    r1.cmd_raises("ip link set %s up" % device)
    _expect(both, set(), "%s, not there" % prefix)
    _address_goes(r1, prefix, address)
    _expect(lambda: _kernel(r1, prefix), device, "%s, the kernel" % prefix)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
