#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

#
# test_zebra_kernel_route_iface_down.py
#
# Copyright (c) 2026 Alphalink
#

"""
test_zebra_kernel_route_iface_down.py: when an interface goes down or loses
its last IPv4 address, the kernel removes the routes through it without a
notification. zebra must drop those kernel routes from its RIB, and only
those: the kernel routes through other interfaces stay, including a kernel
route for the same prefix and metric through another interface.
"""

import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.mgmtd]

# interface: (interface address, kernel route through it)
ROUTES = {
    "dummy1": ("10.10.1.1/24", "10.99.1.1/32"),
    "dummy2": ("10.10.2.1/24", "10.99.2.1/32"),
    "dummy3": ("10.10.3.1/24", "10.99.3.1/32"),
}


def create_interface(r1, ifname, addr):
    r1.cmd_raises("ip link add {} type dummy".format(ifname))
    r1.cmd_raises("ip link set dev {} up".format(ifname))
    r1.cmd_raises("ip address add {} dev {}".format(addr, ifname))


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.load_frr_config()
    tgen.start_router()

    for ifname, (addr, route) in ROUTES.items():
        create_interface(r1, ifname, addr)
        r1.cmd_raises("ip route add {} dev {}".format(route, ifname))


def teardown_module():
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    if get_topogen().routers_have_failure():
        pytest.skip("skipped because of previous test failure")


def kernel_route_interfaces(r1, prefix):
    "Interfaces of the kernel routes of the prefix in the RIB, sorted"
    routes = r1.vtysh_cmd("show ip route {} json".format(prefix), isjson=True)
    return sorted(
        nexthop["interfaceName"]
        for route in routes.get(prefix, [])
        if route["protocol"] == "kernel"
        for nexthop in route["nexthops"]
    )


def expect_interfaces(r1, prefix, want, when):
    test_func = partial(kernel_route_interfaces, r1, prefix)
    _, result = topotest.run_and_expect(test_func, want, 30, 1)
    assert result == want, "kernel routes of {} {}: {}".format(prefix, when, result)


def test_kernel_routes_learnt():
    "The kernel routes of the three interfaces are in the RIB"
    r1 = get_topogen().gears["r1"]

    for ifname, (_, route) in ROUTES.items():
        expect_interfaces(r1, route, [ifname], "at the start")


def test_interface_down():
    "An interface going down removes only the kernel routes through it"
    r1 = get_topogen().gears["r1"]

    r1.cmd_raises("ip link set dev dummy2 down")

    expect_interfaces(r1, ROUTES["dummy2"][1], [], "with dummy2 down")
    for ifname in ("dummy1", "dummy3"):
        expect_interfaces(r1, ROUTES[ifname][1], [ifname], "with dummy2 down")


def test_last_ipv4_address_deleted():
    "An interface losing its last IPv4 address removes only its kernel routes"
    r1 = get_topogen().gears["r1"]

    r1.cmd_raises("ip address del {} dev dummy3".format(ROUTES["dummy3"][0]))

    expect_interfaces(r1, ROUTES["dummy3"][1], [], "without dummy3's address")
    expect_interfaces(r1, ROUTES["dummy1"][1], ["dummy1"], "without dummy3's address")


def test_same_prefix_other_interface():
    "The dead route is dropped by its nexthop, not by its prefix"
    r1 = get_topogen().gears["r1"]
    prefix = "10.99.4.1/32"

    # The kernel holds two routes for one prefix and metric when their tos
    # differ; zebra ignores the tos and keeps two kernel entries. The newer
    # one, through dummy5, is first in the RIB: a delete by prefix and
    # metric alone would remove it instead of the dead one through dummy4.
    create_interface(r1, "dummy4", "10.10.4.1/24")
    create_interface(r1, "dummy5", "10.10.5.1/24")
    r1.cmd_raises("ip route add {} dev dummy4 metric 100".format(prefix))
    expect_interfaces(r1, prefix, ["dummy4"], "before the second")
    r1.cmd_raises("ip route add {} tos 0x10 dev dummy5 metric 100".format(prefix))
    expect_interfaces(r1, prefix, ["dummy4", "dummy5"], "with both interfaces up")

    r1.cmd_raises("ip link set dev dummy4 down")
    expect_interfaces(r1, prefix, ["dummy5"], "with dummy4 down")


def test_same_prefix_newer_interface():
    "The same with the newer of the two routes dead"
    r1 = get_topogen().gears["r1"]
    prefix = "10.99.6.1/32"

    create_interface(r1, "dummy6", "10.10.6.1/24")
    create_interface(r1, "dummy7", "10.10.7.1/24")
    r1.cmd_raises("ip route add {} dev dummy6 metric 100".format(prefix))
    expect_interfaces(r1, prefix, ["dummy6"], "before the second")
    r1.cmd_raises("ip route add {} tos 0x10 dev dummy7 metric 100".format(prefix))
    expect_interfaces(r1, prefix, ["dummy6", "dummy7"], "with both interfaces up")

    r1.cmd_raises("ip link set dev dummy7 down")
    expect_interfaces(r1, prefix, ["dummy6"], "with dummy7 down")


def test_two_paths_end_with_the_last():
    "A route with two paths goes when neither is left, a live one beside it stays"
    r1 = get_topogen().gears["r1"]
    prefix = "10.99.8.1/32"
    beside = "10.99.8.2/32"

    create_interface(r1, "dummy8", "10.10.8.1/24")
    create_interface(r1, "dummy9", "10.10.9.1/24")
    paths = "nexthop dev dummy8 nexthop dev dummy9"
    r1.cmd_raises("ip route add {} metric 100 {}".format(prefix, paths))
    r1.cmd_raises("ip route add {} metric 100 dev dummy9".format(beside))
    expect_interfaces(r1, prefix, ["dummy8", "dummy9"], "with both paths")

    r1.cmd_raises("ip link set dev dummy8 down")
    expect_interfaces(r1, beside, ["dummy9"], "with dummy8 down")
    assert kernel_route_interfaces(r1, prefix), "the route went with its first path"

    r1.cmd_raises("ip link set dev dummy9 down")
    expect_interfaces(r1, prefix, [], "with both down")
    expect_interfaces(r1, beside, [], "with both down")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
