#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel renames a VRF device while zebra and every daemon with state per
VRF run. The VRF of the old name ends and that of the new name starts: the
routes a daemon has for the old name leave the table, those for the new name
come. Nothing contradicts, so no daemon writes a line or ends.

Each case runs with the device up all the time, and with the device down while
it gets the name. contradiction_common.py describes the routers.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from contradiction_common import (
    BLUE,
    RED,
    STATIC_BLUE,
    STATIC_GREEN,
    STATIC_RED,
    STAYING,
    build,
    check_routes,
    expect,
    fresh,
    vrf_device,
)
from lib.vrf_contradiction import ENDING, lines_since, log_sizes, pids, vrf_rename

pytestmark = [pytest.mark.mgmtd]

DAEMONS = ENDING + STAYING
KERNEL = "10.9.9.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    topology = build(request.module.__name__, DAEMONS)
    yield topology
    topology.stop_topology()


@pytest.fixture
def r1(tgen):
    """r1 as it started, and behind the test the same processes: none has
    written a line about a VRF."""
    router = tgen.gears["r1"]
    fresh(router, DAEMONS)
    sizes, before = log_sizes(router, DAEMONS), pids(router)
    yield router
    assert pids(router) == before
    for daemon in DAEMONS:
        assert lines_since(router, daemon, sizes) == [], daemon


def rename_up(node, old, new):
    "The kernel renames the VRF device old to new, which stays up."
    node.cmd_raises("ip link set dev %s name %s" % (old, new))


@pytest.fixture(params=[rename_up, vrf_rename], ids=["up", "down"])
def rename(request):
    return request.param


def check_connected(r1, vrf, prefix, dev):
    "zebra has the prefix of the port of vrf, and the route of the kernel's in it."
    out = r1.vtysh_cmd("show ip route vrf %s json" % vrf, isjson=True) or {}
    for wanted, protocol in ((prefix, "connected"), (KERNEL, "kernel")):
        entry = out.get(wanted, [{}])[0]
        hops = [hop.get("interfaceName") for hop in entry.get("nexthops", [])]
        if entry.get("protocol") != protocol or hops != [dev]:
            return "%s in %s: %s" % (wanted, vrf, entry)
    ports = r1.vtysh_cmd("show interface vrf %s json" % vrf, isjson=True) or {}
    if ports.get(dev, {}).get("vrfName") != vrf:
        return "%s: %s" % (dev, json.dumps(ports.get(dev)))
    return None


def test_a_name_nobody_configured(r1, rename):
    "RED's routes go, and come with its name. The kernel's own stay."
    r1.cmd_raises("ip route add %s dev r1-eth0 table 10" % KERNEL)
    expect(check_connected, r1, "RED", "10.1.0.0/24", "r1-eth0")
    rename(r1, "RED", "PINK")
    expect(check_routes, r1, {20: BLUE})
    if rename is rename_up:
        # a port of a VRF that goes down loses its routes in the kernel
        expect(check_connected, r1, "PINK", "10.1.0.0/24", "r1-eth0")
    rename(r1, "PINK", "RED")
    expect(check_routes, r1, {10: RED, 20: BLUE})
    r1.cmd("ip route del %s table 10" % KERNEL)


def test_a_configured_name(r1, rename):
    "RED's routes go and GREEN's come into the table, and back."
    rename(r1, "RED", "GREEN")
    expect(check_routes, r1, {10: {STATIC_GREEN}, 20: BLUE})
    rename(r1, "GREEN", "RED")
    expect(check_routes, r1, {10: RED, 20: BLUE})


def test_two_names_swapped(r1, rename):
    """RED and BLUE have each other's device. The routes a tenant learned hang on
    its interface and its neighbor, the static ones follow the name."""

    def swap():
        rename(r1, "RED", "SWAP")
        rename(r1, "BLUE", "RED")
        rename(r1, "SWAP", "BLUE")

    swap()
    expect(
        check_routes,
        r1,
        {10: {STATIC_BLUE, "fd00:1:2::/64"}, 20: {STATIC_RED, "fd00:2:2::/64"}},
    )
    swap()
    expect(check_routes, r1, {10: RED, 20: BLUE})


def test_a_new_device_of_the_old_name(r1, rename):
    "RED is another device then, with a number and a table of its own."
    rename(r1, "RED", "PINK")
    vrf_device(r1, "RED", 11)
    expect(check_routes, r1, {11: {STATIC_RED}, 20: BLUE})
    r1.cmd_raises("ip link del RED")
    rename(r1, "PINK", "RED")
    expect(check_routes, r1, {10: RED, 20: BLUE})


def check_pim(r1, vrf, dev):
    "pimd has the interface in vrf, up. It asks zebra for the interfaces once."
    out = r1.vtysh_cmd("show ip pim vrf %s interface json" % vrf, isjson=True) or {}
    state = out.get(dev, {}).get("state")
    return None if state == "up" else "%s in %s: %s" % (dev, vrf, out)


def test_a_name_whose_table_is_taken(r1, rename):
    """Another VRF waits for RED's table and has it with the end of the first name.
    RED is there again without a table: its routes and its port come when that VRF
    goes."""
    r1.vtysh_multicmd("configure terminal\ninterface r1-eth0\nip pim")
    expect(check_pim, r1, "RED", "r1-eth0")
    rename(r1, "RED", "PINK")
    r1.cmd_raises("ip link add WAITS type vrf table 10")
    rename(r1, "PINK", "RED")
    expect(check_routes, r1, {20: BLUE})
    r1.cmd_raises("ip link del WAITS")
    expect(check_routes, r1, {10: RED, 20: BLUE})
    expect(check_pim, r1, "RED", "r1-eth0")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
