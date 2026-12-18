#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An IPv4 and an IPv6 route with the same interface-only next hops.

    r1-eth0 [r1] r1-eth1

r1 has a static route of each family through r1-eth0 and r1-eth1 alone,
without a gateway. zebra installs each through a nexthop group. The
kernel ties a nexthop without a gateway to a family, and an IPv6 route
cannot use a group with an IPv4 member, so each family needs a group of
its own. The tests install the two families in both orders and check that
both routes are installed in zebra and in the kernel, each through a group
of its own family.
"""

import json
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import static_model
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.staticd]

ROUTES = {
    "ipv4": ("ip", "198.51.100.0/24"),
    "ipv6": ("ipv6", "2001:db8:100::/64"),
}
INTERFACES = ["r1-eth0", "r1-eth1"]


def build_topo(tgen):
    "r1 with two links."
    tgen.add_router("r1")
    for number, interface in enumerate(INTERFACES, start=1):
        switch = tgen.add_switch("s%d" % number)
        switch.add_link(tgen.gears["r1"], nodeif=interface)


def setup_module(mod):
    "Start r1 with both routes configured."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _router():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def _zebra_route(router, family):
    """zebra's route of family: installed, failed, its group and the
    interfaces of its active next hops. None without the route."""
    command, prefix = ROUTES[family]
    output = router.vtysh_cmd("show %s route %s json" % (command, prefix), isjson=True)
    for route in output.get(prefix, []):
        if route.get("protocol") != "static":
            continue
        return {
            "installed": route.get("installed", False),
            "failed": route.get("failed", False),
            "group": route.get("nexthopGroupId"),
            "interfaces": sorted(
                nh.get("interfaceName")
                for nh in route.get("nexthops", [])
                if nh.get("active")
            ),
        }
    return None


def _kernel_route(router, family):
    """The kernel route of family: the ids and devices of the leaf
    nexthops of its group. None without the route."""
    _, prefix = ROUTES[family]
    option = "-6" if family == "ipv6" else "-4"
    routes = json.loads(router.cmd_raises("ip %s -j route show %s" % (option, prefix)))
    if not routes:
        return None
    route = routes[0]
    if "nhid" not in route:
        return {"group": False, "devs": [], "ids": []}
    group = json.loads(router.cmd_raises("ip -j nexthop get id %d" % route["nhid"]))[0]
    devs = []
    ids = []
    for member in group.get("group", []):
        leaf = json.loads(router.cmd_raises("ip -j nexthop get id %d" % member["id"]))[
            0
        ]
        logger.info("%s: kernel nexthop of %s: %s", router.name, prefix, leaf)
        devs.append(leaf.get("dev"))
        ids.append(member["id"])
    return {"group": "group" in group, "devs": sorted(devs), "ids": sorted(ids)}


def _expect_installed(router):
    """Both routes installed in zebra and in the kernel, through groups and
    leaf nexthops of their own."""
    groups = {}
    leaves = {}
    for family in ROUTES:
        expected = {
            "installed": True,
            "failed": False,
            "interfaces": INTERFACES,
        }

        def _zebra(family=family):
            route = _zebra_route(router, family)
            if route is None:
                return None
            groups[family] = route.pop("group")
            return route

        _, result = topotest.run_and_expect(_zebra, expected, count=30, wait=1)
        assert result == expected, "zebra route of %s: %s, expected %s" % (
            family,
            result,
            expected,
        )

        expected = {"group": True, "devs": INTERFACES}

        def _kernel(family=family):
            route = _kernel_route(router, family)
            if route is None:
                return None
            leaves[family] = route.pop("ids")
            return route

        _, result = topotest.run_and_expect(_kernel, expected, count=30, wait=1)
        assert result == expected, "kernel route of %s: %s, expected %s" % (
            family,
            result,
            expected,
        )
    assert groups["ipv4"] != groups["ipv6"], "both families share group %s" % (
        groups["ipv4"]
    )
    shared = set(leaves["ipv4"]) & set(leaves["ipv6"])
    assert not shared, "both families share kernel nexthops %s" % sorted(shared)


def _configure(router, families, remove=False):
    "Add (or remove) the routes of families, one family after the other."
    prefix = "no " if remove else ""
    for family in families:
        command, route = ROUTES[family]
        for interface in INTERFACES:
            static_model.vtysh_cmd(
                router,
                "configure terminal\n%s%s route %s %s\n"
                % (prefix, command, route, interface),
            )


def _gone(router):
    for family in ROUTES:
        if _zebra_route(router, family) is not None:
            return "%s still in zebra" % family
    return None


def _reinstall(router, families):
    _configure(router, ROUTES, remove=True)
    _, result = topotest.run_and_expect(partial(_gone, router), None, count=30, wait=1)
    assert result is None, result
    _configure(router, families)
    _expect_installed(router)


def test_both_families_from_config():
    "Both routes of the configuration are installed."
    _expect_installed(_router())


def test_ipv4_first():
    "The IPv4 route is installed first, then the IPv6 route."
    _reinstall(_router(), ["ipv4", "ipv6"])


def test_ipv6_first():
    "The IPv6 route is installed first, then the IPv4 route."
    _reinstall(_router(), ["ipv6", "ipv4"])


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
