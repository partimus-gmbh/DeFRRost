#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Routes sent again after the kernel lost their nexthop group.

    [r1] r1-eth0        [r2] r2-eth0

Linux deletes the routes through a nexthop group it deletes: the IPv4 ones
without a notification, the IPv6 ones with a notification only while
net.ipv4.nexthop_compat_mode is 1. It is 1 on r1 and 0 on r2.

Each router has, in each family, a static route through two gateways, so
through a nexthop group, and a route of sharpd through one gateway,
through a group of one. The kernel loses the groups when they are
deleted ("ip nexthop del") and when the device of their nexthops goes down
and at once up again, and zebra installs them again under their ids. Then
the owner of each route sends it again with the same next hops: staticd
with a new tag, sharpd by installing it again. zebra takes it through the
same group, and the route must then be in the kernel through it.

Not promised: zebra does not by itself put back a route the kernel dropped
with its group. Until the route's owner sends it again, the route is not
in the kernel, and zebra can show it as installed or as not installed:
where the kernel tells zebra of the deletion, zebra tries to install the
route again at once, which fails while the group is neither installed nor
queued again. So before the routes are sent again the test requires only
the groups back in the kernel and nothing queued.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.sharpd, pytest.mark.staticd]

# net.ipv4.nexthop_compat_mode of each router
COMPAT_MODE = {"r1": 1, "r2": 0}

# the owner, the show command and the gateways of each route, by family
# and prefix
ROUTES = {
    ("ipv4", "198.51.100.0/24"): ("static", "ip", ["10.0.1.2", "10.0.1.3"]),
    ("ipv6", "2001:db8:100::/64"): (
        "static",
        "ipv6",
        ["2001:db8:1::2", "2001:db8:1::3"],
    ),
    ("ipv4", "198.51.104.1/32"): ("sharp", "ip", ["10.0.1.4"]),
    ("ipv6", "2001:db8:104::1/128"): ("sharp", "ipv6", ["2001:db8:1::4"]),
}


def build_topo(tgen):
    "Two routers with one link each."
    for name in COMPAT_MODE:
        tgen.add_router(name)
        switch = tgen.add_switch("s-%s" % name)
        switch.add_link(tgen.gears[name], nodeif="%s-eth0" % name)


def setup_module(mod):
    "Set each router's compat mode, then start it with the static routes."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, mode in COMPAT_MODE.items():
        router = tgen.gears[name]
        router.cmd_raises("sysctl -w net.ipv4.nexthop_compat_mode=%d" % mode)
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            extra_daemons=[(TopoRouter.RD_SHARP, None)],
        )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _routers():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return [tgen.gears[name] for name in COMPAT_MODE]


def _zebra_route(router, family, prefix):
    """zebra's route of the owner: installed, queued, its tag and the group
    it is installed through. None without it."""
    owner, command, _ = ROUTES[family, prefix]
    output = router.vtysh_cmd("show %s route %s json" % (command, prefix), isjson=True)
    for route in output.get(prefix, []):
        if route.get("protocol") == owner:
            return {
                "installed": route.get("installed", False),
                "queued": route.get("queued", False),
                "tag": route.get("tag", 0),
                "group": route.get(
                    "installedNexthopGroupId", route.get("nexthopGroupId")
                ),
            }
    return None


def _kernel_nhid(router, family, prefix):
    "The nexthop id of the kernel's route, None without the route."
    option = "-6" if family == "ipv6" else "-4"
    routes = json.loads(router.cmd_raises("ip %s -j route show %s" % (option, prefix)))
    return routes[0].get("nhid") if routes else None


def _kernel_has_nexthop(router, nhid):
    "Whether the kernel has the nexthop or group nhid."
    return bool(router.run("ip -j nexthop get id %d 2>/dev/null" % nhid).strip())


def _state(router, family, prefix):
    "zebra's view of a route and whether the kernel has it through its group."
    zebra = _zebra_route(router, family, prefix)
    if not zebra:
        return None
    return {
        "installed": zebra["installed"],
        "queued": zebra["queued"],
        "in the kernel through zebra's group": _kernel_nhid(router, family, prefix)
        == zebra["group"],
    }


EXPECTED = {
    "installed": True,
    "queued": False,
    "in the kernel through zebra's group": True,
}


def _expect_routes(routers, what):
    """Every route of every router installed in zebra and in the kernel
    through zebra's group. The routes that are not, in one assertion."""
    missing = {}
    for router in routers:
        for family, prefix in ROUTES:
            _, result = topotest.run_and_expect(
                lambda family=family, prefix=prefix: _state(router, family, prefix),
                EXPECTED,
                count=30,
                wait=1,
            )
            if result != EXPECTED:
                missing["%s %s" % (router.name, prefix)] = result
    assert not missing, "%s: routes not as expected: %s" % (what, missing)


def _groups(router):
    "zebra's group of each route, by family and prefix."
    return {route: _zebra_route(router, *route)["group"] for route in ROUTES}


def _group_state(router, family, prefix):
    """Whether zebra has the route queued and whether the kernel has its
    group. Whether zebra holds it as installed is not part of it: until the
    owner sends the route again that is not promised either way."""
    zebra = _zebra_route(router, family, prefix)
    if not zebra:
        return None
    return {
        "queued": zebra["queued"],
        "group in the kernel": _kernel_has_nexthop(router, zebra["group"]),
    }


def _expect_groups_back(routers, what):
    """zebra has every route and nothing of it queued, and the kernel holds
    its group again, as zebra installed it again."""
    expected = {"queued": False, "group in the kernel": True}
    missing = {}
    for router in routers:
        for family, prefix in ROUTES:
            _, result = topotest.run_and_expect(
                lambda family=family, prefix=prefix: _group_state(
                    router, family, prefix
                ),
                expected,
                count=30,
                wait=1,
            )
            if result != expected:
                missing["%s %s" % (router.name, prefix)] = result
    assert not missing, "%s: groups not back: %s" % (what, missing)


def _send_again(routers, tag):
    """The owner of every route sends it again with the same next hops:
    staticd with the new tag, sharpd by installing it again."""
    for router in routers:
        for (family, prefix), (owner, command, gateways) in ROUTES.items():
            if owner == "static":
                router.vtysh_multicmd(
                    "".join(
                        "%s route %s %s tag %d\n" % (command, prefix, gateway, tag)
                        for gateway in gateways
                    ),
                    pretty_output=False,
                    raises=True,
                )
            else:
                router.vtysh_cmd(
                    "sharp install routes %s nexthop %s 1"
                    % (prefix.split("/")[0], gateways[0])
                )
    for router in routers:
        for family, prefix in ROUTES:
            if ROUTES[family, prefix][0] != "static":
                continue
            _, result = topotest.run_and_expect(
                lambda family=family, prefix=prefix: _zebra_route(
                    router, family, prefix
                )["tag"],
                tag,
                count=30,
                wait=1,
            )
            assert result == tag, "%s %s: zebra's tag %s, not %d" % (
                router.name,
                prefix,
                result,
                tag,
            )


def _groups_unchanged(routers, groups, what):
    "Every route is still through the group it was before."
    for router in routers:
        now = _groups(router)
        assert now == groups[router.name], "%s: %s: groups %s, before %s" % (
            router.name,
            what,
            now,
            groups[router.name],
        )


# the connected route of the link, by family
CONNECTED = {"ip": "10.0.1.0/24", "ipv6": "2001:db8:1::/64"}


def _expect_connected(router):
    """zebra has the link's connected route of each family selected: a
    route of sharpd sent before it is not installed when it comes."""
    for command, prefix in CONNECTED.items():

        def selected(command=command, prefix=prefix):
            output = router.vtysh_cmd(
                "show %s route %s json" % (command, prefix), isjson=True
            )
            return any(
                route.get("protocol") == "connected" and route.get("selected")
                for route in output.get(prefix, [])
            )

        _, result = topotest.run_and_expect(selected, True, count=30, wait=1)
        assert result, "%s: no connected route %s" % (router.name, prefix)


def test_routes_installed():
    "Every route is installed through a group."
    routers = _routers()
    for router in routers:
        logger.info("%s: kernel %s", router.name, router.cmd("uname -r").strip())
        mode = router.cmd_raises("sysctl -n net.ipv4.nexthop_compat_mode").strip()
        assert mode == str(COMPAT_MODE[router.name]), "%s: compat mode %s" % (
            router.name,
            mode,
        )
        _expect_connected(router)
        for (family, prefix), (owner, _, gateways) in ROUTES.items():
            if owner == "sharp":
                router.vtysh_cmd(
                    "sharp install routes %s nexthop %s 1"
                    % (prefix.split("/")[0], gateways[0])
                )
    _expect_routes(routers, "after start")
    for router in routers:
        for (family, prefix), group in _groups(router).items():
            nexthop = json.loads(router.cmd_raises("ip -j nexthop get id %d" % group))
            assert "group" in nexthop[0], "%s %s: kernel nexthop %s" % (
                router.name,
                prefix,
                nexthop,
            )


def test_sent_again_after_group_deleted():
    """The kernel's groups are deleted and zebra installs them again. The
    IPv4 routes are then not in the kernel. Once their owners send them again,
    every route is in the kernel through the same group."""
    routers = _routers()
    groups = {router.name: _groups(router) for router in routers}
    for router in routers:
        for group in sorted(set(groups[router.name].values())):
            router.cmd_raises("ip nexthop del id %d" % group)
    _expect_groups_back(routers, "after the deletion")
    for router in routers:
        for family, prefix in ROUTES:
            nhid = _kernel_nhid(router, family, prefix)
            logger.info("%s %s: kernel route through %s", router.name, prefix, nhid)
            if family == "ipv4":
                assert nhid is None, (
                    "%s %s: the kernel kept the route through the deleted group "
                    "%s, nothing to send again" % (router.name, prefix, nhid)
                )
    _send_again(routers, 2)
    _groups_unchanged(routers, groups, "sent again")
    _expect_routes(routers, "sent again after the deletion of the groups")


def test_sent_again_after_device_flap():
    """The device of every route's next hops goes down and at once up again.
    zebra installs the groups again; a route may then be installed or not.
    Once the owners sent the routes again, every route is installed and in
    the kernel through zebra's group."""
    routers = _routers()
    for router in routers:
        router.cmd_raises(
            "ip link set %s-eth0 down && ip link set %s-eth0 up"
            % (router.name, router.name)
        )
    _expect_groups_back(routers, "after the flap")
    for router in routers:
        for family, prefix in ROUTES:
            logger.info(
                "%s %s: after the flap: zebra %s, kernel route through %s",
                router.name,
                prefix,
                _zebra_route(router, family, prefix),
                _kernel_nhid(router, family, prefix),
            )
    _send_again(routers, 3)
    _expect_routes(routers, "sent again after the device flap")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
