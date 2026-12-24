#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which next hops of a route are active and which route of a prefix goes to the
kernel is for the processing of the prefix. A device or an address that comes
back does not bring back a next hop that the route map of the protocol denies,
and an answer of the dataplane does not have a prefix processed for a route that
is not chosen.

r1 writes its routes through nexthop objects, r3 without them. sharpd does not
send its routes again by itself.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.sharpd]

ROUTERS = ("r1", "r3")

each_router = pytest.mark.parametrize("name", ROUTERS)

# the prefix of a route, what sharpd installs it over, and the numbers of the
# links that it goes over when all are up
ROUTES = {
    "203.0.113.1/32": ("nexthop-group denied", {1}),
    "203.0.113.2/32": ("nexthop 10.0.1.2", set()),
    "203.0.113.3/32": ("nexthop-group permitted", {0, 1}),
    "2001:db8:100::1/128": ("nexthop-group denied6", {1}),
    "2001:db8:100::2/128": ("nexthop 2001:db8:1::2", set()),
    "2001:db8:100::3/128": ("nexthop-group permitted6", {0, 1}),
}


def build_topo(tgen):
    for name in ROUTERS:
        router = tgen.add_router(name)
        for link in range(2):
            tgen.add_switch("%s-s%d" % (name, link)).add_link(router)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            extra_daemons=[(TopoRouter.RD_SHARP, None)],
        )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture
def router(name):
    return get_topogen().gears[name]


def _family(prefix):
    return "ipv6" if ":" in prefix else "ip"


def _shown(router, prefix):
    command = "show %s route %s json" % (_family(prefix), prefix)
    return router.vtysh_cmd(command, isjson=True).get(prefix, [])


def _zebra_by(router, prefix):
    "The links the active next hops of sharpd's route go over"
    return {
        int(hop["interfaceName"][-1])
        for route in _shown(router, prefix)
        if route["protocol"] == "sharp"
        for hop in route["nexthops"]
        if hop.get("active")
    }


def _kernel_by(router, prefix):
    option = "-6" if _family(prefix) == "ipv6" else "-4"
    shown = json.loads(router.cmd_raises("ip %s -j route show %s" % (option, prefix)))
    return {
        int(hop["dev"][-1])
        for route in shown
        for hop in route.get("nexthops", [route])
        if "dead" not in hop.get("flags", [])
    }


def _install(router, prefix, over):
    router.vtysh_cmd("sharp install routes %s %s 1" % (prefix.split("/")[0], over))


def _wrong(router, routes, up=(0, 1)):
    "The routes that do not go over the links they are to go over"
    wrong = {}
    for prefix, (_, links) in routes.items():
        want = links & set(up)
        have = (_zebra_by(router, prefix), _kernel_by(router, prefix))
        if have != (want, want):
            wrong[prefix] = "zebra %s, kernel %s, not %s" % (*have, want)
    return wrong


def _go_as_said(router, routes, what, up=(0, 1)):
    _, wrong = topotest.run_and_expect(
        lambda: _wrong(router, routes, up), {}, count=60, wait=0.5
    )
    assert not wrong, "%s: %s" % (what, wrong)


def _stay(router, routes, what):
    "Nothing that comes late changes what the routes go over"
    end = time.monotonic() + 3
    while time.monotonic() < end:
        wrong = _wrong(router, routes)
        assert not wrong, "%s: %s" % (what, wrong)
        topotest.sleep(0.3)


def _connected(router, prefix):
    return [route["protocol"] for route in _shown(router, prefix)]


@each_router
def test_denied_from_the_start(router):
    for prefix, (over, _) in ROUTES.items():
        _install(router, prefix, over)
    _go_as_said(router, ROUTES, "installed")


@each_router
def test_an_address_comes(router, name):
    subnets = ("10.0.8.0/24", "2001:db8:8::/64")
    for subnet in subnets:
        address = subnet.replace(".0/", ".1/").replace("::/", "::1/")
        router.cmd_raises("ip addr add %s dev %s-eth0" % (address, name))
        topotest.run_and_expect(
            lambda: "connected" in _connected(router, subnet), True, count=40, wait=0.5
        )
        assert "connected" in _connected(router, subnet)
    _stay(router, ROUTES, "one more address")


@each_router
def test_a_route_on_link_comes(router, name):
    for option, subnet in (("-4", "10.0.9.0/24"), ("-6", "2001:db8:9::/64")):
        router.cmd_raises("ip %s route add %s dev %s-eth0" % (option, subnet, name))
        topotest.run_and_expect(
            lambda: bool(_connected(router, subnet)), True, count=40, wait=0.5
        )
        assert _connected(router, subnet)
    _stay(router, ROUTES, "a route on link")


@each_router
def test_the_link_comes_back(router, name):
    # the addresses of IPv6 stay
    router.cmd_raises("sysctl -w net.ipv6.conf.%s-eth0.keep_addr_on_down=1" % name)
    router.cmd_raises("ip link set %s-eth0 down" % name)
    _go_as_said(router, ROUTES, "the link is down", up=(1,))
    router.cmd_raises("ip link set %s-eth0 up" % name)
    _go_as_said(router, ROUTES, "the link is back")
    _stay(router, ROUTES, "the link is back")


@each_router
def test_routes_come_while_the_link_is_down(router, name):
    routes = {
        prefix.replace("113.", "113.1").replace("100::", "100::1"): how
        for prefix, how in ROUTES.items()
    }
    router.cmd_raises("ip link set %s-eth0 down" % name)
    _go_as_said(router, ROUTES, "the link is down", up=(1,))
    for prefix, (over, _) in routes.items():
        _install(router, prefix, over)
    _go_as_said(router, routes, "sent while the link is down", up=(1,))
    router.cmd_raises("ip link set %s-eth0 up" % name)
    _go_as_said(router, routes, "the link comes after them")
    _stay(router, routes, "the link comes after them")


@each_router
def test_routes_are_sent_again_while_the_link_is_down(router, name):
    "Some as they were, others without the next hop over that link"
    again = {
        prefix: ROUTES[prefix] for prefix in ROUTES if "permitted" in ROUTES[prefix][0]
    }
    without = {
        "203.0.113.13/32": ("nexthop 10.0.2.2", {1}),
        "2001:db8:100::13/128": ("nexthop 2001:db8:2::2", {1}),
    }
    routes = {**again, **without}
    router.cmd_raises("ip link set %s-eth0 down" % name)
    _go_as_said(router, routes, "the link is down", up=(1,))
    # zebra has taken the others when it has the last one
    last = {
        "203.0.113.30/32": ("nexthop 10.0.2.2", {1}),
        "2001:db8:100::30/128": ("nexthop 2001:db8:2::2", {1}),
    }
    for prefix, (over, _) in {**routes, **last}.items():
        _install(router, prefix, over)
    _go_as_said(router, {**routes, **last}, "sent again while the link is down", (1,))
    router.cmd_raises("ip link set %s-eth0 up" % name)
    _go_as_said(router, routes, "the link comes after they were sent again")
    _stay(router, routes, "the link comes after they were sent again")


@each_router
def test_a_route_that_is_not_chosen_is_no_work(router, name):
    "A route of distance 255 is never chosen, also when it is to go before others"
    prefix = "203.0.113.200/32"
    router.cmd_raises("ip route add %s dev %s-eth1" % (prefix, name))
    topotest.run_and_expect(
        lambda: _connected(router, prefix), ["kernel"], count=40, wait=0.5
    )
    router.vtysh_cmd(
        "sharp install routes 203.0.113.200 nexthop 10.0.2.2 1 distance 255 fib-override"
    )

    def both():
        return {r["protocol"]: r["distance"] for r in _shown(router, prefix)}

    want = {"kernel": 0, "sharp": 255}
    _, have = topotest.run_and_expect(both, want, count=40, wait=0.5)
    assert have == want

    def processed():
        shown = router.vtysh_cmd("show zebra metaq json", isjson=True)
        return shown["total"]

    before = processed()
    topotest.sleep(10, "count what zebra processes while nothing happens")
    done = processed() - before
    assert done < 20, "%d prefixes were processed while nothing happened" % done


@each_router
def test_the_only_address_goes_and_comes_at_once(router, name):
    "The kernel drops its own routes with the address, whether zebra saw it go or not"
    prefix = "198.51.100.0/24"
    router.cmd_raises("ip route add %s dev %s-eth1" % (prefix, name))
    topotest.run_and_expect(
        lambda: bool(_connected(router, prefix)), True, count=40, wait=0.5
    )
    assert _connected(router, prefix)

    device = "%s-eth1" % name
    router.cmd_raises(
        "printf 'addr del 10.0.2.1/24 dev %s\\naddr add 10.0.2.1/24 dev %s\\n'"
        " | ip -batch -" % (device, device)
    )
    shown = json.loads(router.cmd_raises("ip -j route show %s" % prefix))
    assert not shown, "the kernel kept its route"
    _, have = topotest.run_and_expect(
        lambda: _connected(router, prefix), [], count=20, wait=0.5
    )
    assert have == [], "zebra has a route that the kernel dropped"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
