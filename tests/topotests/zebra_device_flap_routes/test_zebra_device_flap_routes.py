#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel drops the routes over a device with its link and brings none of
them back. zebra writes them again when the device is up, also when no daemon
sends them again: sharpd never does, bgpd is away for a graceful restart.

    r1 ==(eth0, eth1)== peer ==(eth0, eth1)== r3

r1 writes its routes through nexthop objects, r3 without them. That decides
what the kernel drops: with the objects a route goes when its device loses the
carrier, without them only when the device is set down.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.route_watch import RouteWatch
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.sharpd, pytest.mark.staticd]

# the number of each router's first link to peer
ROUTERS = {"r1": 1, "r3": 3}

# the prefix and an address in it, whether the route goes over eth0 alone, and
# what sharpd is told to install it over
ROUTES = {
    "bgp": ("192.0.2.0/24", "192.0.2.1", True, None),
    "gateway": ("203.0.113.1/32", "203.0.113.1", True, "nexthop 10.0.{link}.2"),
    "both": ("203.0.113.2/32", "203.0.113.2", False, "nexthop-group both"),
    "other": ("203.0.113.3/32", "203.0.113.3", False, "nexthop 10.0.{other}.2"),
    "gateway6": (
        "2001:db8:100::1/128",
        "2001:db8:100::1",
        True,
        "nexthop 2001:db8:{link}::2",
    ),
    "linklocal6": (
        "2001:db8:100::2/128",
        "2001:db8:100::2",
        True,
        "nexthop-group linklocal",
    ),
}

# a daemon that comes back or a peer that is found again takes longer
SOON = 10

# the routers whose routes are there and whose bgpd is gone
ready = set()

each_router = pytest.mark.parametrize("name", ROUTERS)


def build_topo(tgen):
    peer = tgen.add_router("peer")
    for name in ROUTERS:
        router = tgen.add_router(name)
        tgen.add_link(peer, router)
        tgen.add_link(peer, router)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for port in range(4):
        tgen.gears["peer"].cmd_raises(
            "ip addr add fe80::2/64 dev peer-eth%d nodad" % port
        )
    for name, router in tgen.routers().items():
        # else the kernel tells every route of a group that is written again
        router.cmd_raises("sysctl -w net.ipv4.nexthop_compat_mode=0")
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            extra_daemons=[(TopoRouter.RD_SHARP, None)],
        )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _family(prefix):
    return "ipv6" if ":" in prefix else "ip"


def _zebra_has(router, prefix):
    "Whether zebra says its route to prefix is in the kernel"
    shown = router.vtysh_cmd(
        "show %s route %s json" % (_family(prefix), prefix), isjson=True
    )
    return any(
        route.get("installed", False) and not route.get("queued", False)
        for route in shown.get(prefix, [])
        if route.get("selected")
    )


def _kernel_has(router, prefix):
    option = "-6" if _family(prefix) == "ipv6" else "-4"
    return bool(
        json.loads(router.cmd_raises("ip %s -j route show %s" % (option, prefix)))
    )


def _reaches(router, address):
    return " 0% packet loss" in router.cmd("ping -c 1 -W 1 " + address)


def _missing(router):
    "What is not there of each route: in zebra, in the kernel, peer's answer"
    missing = {}
    for name, (prefix, address, _, _) in ROUTES.items():
        there = {
            "zebra": _zebra_has(router, prefix),
            "kernel": _kernel_has(router, prefix),
            "answer": _reaches(router, address),
        }
        if not all(there.values()):
            missing[name] = [where for where, ok in there.items() if not ok]
    return missing


def _not_as_in_the_kernel(router):
    "The routes of which zebra says something else than what is so"
    wrong = {}
    for name, (prefix, _, _, _) in ROUTES.items():
        zebra, kernel = _zebra_has(router, prefix), _kernel_has(router, prefix)
        if zebra != kernel:
            wrong[name] = {"zebra": zebra, "kernel": kernel}
    return wrong


@pytest.fixture(name="router")
def fixture_router(name):
    """The router with every route of ROUTES, its bgpd gone for a graceful
    restart"""
    tgen = get_topogen()
    router = tgen.gears[name]
    link = ROUTERS[name]
    if name in ready:
        return router
    for prefix, address, _, over in ROUTES.values():
        if over:
            router.vtysh_cmd(
                "sharp install routes %s %s 1"
                % (address, over.format(link=link, other=link + 1)),
            )
    _, missing = topotest.run_and_expect(lambda: _missing(router), {}, count=60, wait=1)
    assert missing == {}, "%s lacks routes: %s" % (name, missing)
    kill_router_daemons(tgen, name, ["bgpd"])
    missing = _missing(router)
    assert missing == {}, "%s lacks routes without bgpd: %s" % (name, missing)
    ready.add(name)
    return router


def _flap(router, down, up):
    """The routes of router over a device that goes down by the command down
    and comes back by up. Those with another device are not written again"""
    stay = [address for _, address, alone, _ in ROUTES.values() if not alone]
    watch = RouteWatch(router)
    try:
        down()
        topotest.expect_within(
            lambda: _not_as_in_the_kernel(router), {}, SOON, "routes, device down"
        )
        for address in stay:
            assert _reaches(router, address), "%s, device down" % address
        up()
        topotest.expect_within(
            lambda: _missing(router), {}, SOON, "missing routes, device up again"
        )
        changes = watch.changes(*stay)
    finally:
        watch.stop()
    assert not changes, "routes with another device were written: %s" % changes


@each_router
def test_device_is_set_down_and_up(router):
    device = router.name + "-eth0"
    _flap(
        router,
        lambda: router.cmd_raises("ip link set %s down" % device),
        lambda: router.cmd_raises("ip link set %s up" % device),
    )


@each_router
def test_device_is_set_down_and_up_at_once(router):
    "The kernel's news of both can come to zebra together"
    device = router.name + "-eth0"
    _flap(
        router,
        lambda: router.cmd_raises(
            "ip link set %s down && ip link set %s up" % (device, device)
        ),
        lambda: None,
    )


@each_router
def test_device_is_set_down_and_loses_its_addresses(router):
    """The kernel's default: the global IPv6 addresses go with the device.
    What needs one of them can come back only after zebra put it back"""
    device = router.name + "-eth0"
    keep = "sysctl -w net.ipv6.conf.all.keep_addr_on_down=%d"

    def down():
        router.cmd_raises("ip link set %s down" % device)
        left = router.cmd_raises("ip -6 -o addr show dev %s scope global" % device)
        assert not left, "the kernel kept %s" % left

    router.cmd_raises(keep % 0)
    try:
        _flap(router, down, lambda: router.cmd_raises("ip link set %s up" % device))
    finally:
        router.cmd_raises(keep % 1)


@each_router
def test_address_comes_back_after_the_device(router):
    """A route whose gateway is in the subnet of an address that zebra does
    not configure: somebody puts it back when the device has long been up"""
    peer = get_topogen().gears["peer"]
    link = ROUTERS[router.name]
    device = router.name + "-eth0"
    subnet = "2001:db8:1%d::" % link
    prefix, address = "2001:db8:100::3/128", "2001:db8:100::3"
    add = "ip addr add %s1/64 dev %s nodad" % (subnet, device)
    keep = "sysctl -w net.ipv6.conf.all.keep_addr_on_down=%d"

    def has_route():
        return {
            "zebra": _zebra_has(router, prefix),
            "kernel": _kernel_has(router, prefix),
        }

    peer.cmd_raises("ip addr replace %s dev lo" % prefix)
    peer.cmd_raises("ip addr add %s2/64 dev peer-eth%d nodad" % (subnet, link - 1))
    router.cmd_raises(add)
    router.vtysh_cmd("sharp install routes %s nexthop %s2 1" % (address, subnet))
    there = {"zebra": True, "kernel": True}
    _, got = topotest.run_and_expect(has_route, there, count=30, wait=1)
    assert got == there, "the route to %s: %s" % (prefix, got)

    router.cmd_raises(keep % 0)
    try:
        router.cmd_raises("ip link set %s down && ip link set %s up" % (device, device))
        topotest.expect_within(
            lambda: _missing(router), {}, SOON, "missing routes, device up again"
        )
        gone = {"zebra": False, "kernel": False}
        assert has_route() == gone, "the route without the address"
        router.cmd_raises(add)
        topotest.expect_within(has_route, there, SOON, "the address is back")
        assert _reaches(router, address)
    finally:
        router.cmd_raises(keep % 1)


@each_router
def test_device_loses_its_carrier(router):
    peer = get_topogen().gears["peer"]
    device = "peer-eth%d" % (ROUTERS[router.name] - 1)
    _flap(
        router,
        lambda: peer.cmd_raises("ip link set %s down" % device),
        lambda: peer.cmd_raises(
            "ip link set %s up && ip addr replace fe80::2/64 dev %s nodad"
            % (device, device)
        ),
    )


@each_router
def test_both_devices_go_down_one_after_the_other(router):
    """The route over both devices goes with the second one and comes back
    with the first that is up"""
    prefix, address, _, _ = ROUTES["both"]
    eth0, eth1 = ("%s-eth%d" % (router.name, port) for port in range(2))
    for device in (eth0, eth1):
        router.cmd_raises("ip link set %s down" % device)
        topotest.expect_within(
            lambda: _not_as_in_the_kernel(router), {}, SOON, "routes, %s down" % device
        )
    assert not _zebra_has(router, prefix)
    router.cmd_raises("ip link set %s up" % eth0)
    topotest.expect_within(
        lambda: _reaches(router, address), True, SOON, "one device is up again"
    )
    router.cmd_raises("ip link set %s up" % eth1)
    topotest.expect_within(
        lambda: _missing(router), {}, SOON, "missing routes, both devices up again"
    )


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
