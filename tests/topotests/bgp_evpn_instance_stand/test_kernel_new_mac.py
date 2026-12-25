#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel keeps of a VTEP's next hops and router MACs when a device gets
another MAC address. No daemon runs.

- The neighbors of the device whose MAC changes are gone, whatever wrote them:
  permanent, NOARP and extern_learn ones alike. Those of the other devices
  stay.
- A VLAN device that has its bridge's MAC gets the new one with the bridge, and
  its neighbors go too.
- The FDB rows stay, those of the VXLAN device and those of the bridge.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import Topogen
from lib.topolog import logger
from stand import bridge, map_vni, sh, svi

pytestmark = [pytest.mark.evpn]

NEW_MAC = "00:00:5e:00:53:77"
# the last byte of the address: how the neighbor is written
NEIGHBORS = {
    1: "nud permanent",
    2: "nud noarp",
    3: "nud reachable extern_learn",
    4: "nud noarp extern_learn router",
    5: "nud permanent extern_learn",
}
# the last byte of the MAC: how the row is written
ROWS = {
    1: "self permanent dst 10.0.0.2 src_vni 1000",
    2: "self extern_learn dst 10.0.0.2 src_vni 1000",
    3: "master static vlan 99",
    4: "master extern_learn vlan 99",
}


@pytest.fixture(scope="module", name="r1")
def fixture_r1(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    yield tgen.gears["r1"]
    tgen.stop_topology()


@pytest.fixture(name="devs")
def fixture_devs(r1):
    "A bridge with a single VXLAN device and an SVI, both with neighbors."
    sh(
        r1,
        "ip addr replace 10.0.0.1/32 dev lo",
        "ip link add RED type vrf table 10",
        "ip link set RED up",
    )
    bridge(r1, "br0")
    sh(
        r1,
        "ip link set br0 address 00:00:5e:00:53:70",
        "ip link add vxlan0 type vxlan dstport 4789 local 10.0.0.1 nolearning external",
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
        "bridge vlan add vid 99 dev vxlan0",
        "ip link set vxlan0 up",
    )
    map_vni(r1, 1000, 99)
    svi(r1, "br0", 99)
    for last, how in ROWS.items():
        sh(r1, "bridge fdb replace 00:00:5e:00:54:%02x dev vxlan0 %s" % (last, how))
    for dev in ("vxlan0", "vlan99"):
        for last, how in NEIGHBORS.items():
            sh(
                r1,
                "ip neigh replace 10.9.0.%d lladdr 00:00:5e:00:55:%02x dev %s %s"
                % (last, last, dev, how),
            )
    assert neighbors(r1) == {"vxlan0": set(NEIGHBORS), "vlan99": set(NEIGHBORS)}
    assert rows(r1) == set(ROWS)
    yield
    sh(r1, "ip link del vlan99", "ip link del vxlan0", "ip link del br0")
    sh(r1, "ip link del RED")


def neighbors(router):
    "The neighbors each device has, by the last byte of their address."
    out = {}
    for dev in ("vxlan0", "vlan99"):
        entries = json.loads(
            router.cmd_raises("ip -j neigh show nud all dev %s" % dev) or "[]"
        )
        got = [e["dst"].split(".") for e in entries if e["dst"].startswith("10.9.")]
        out[dev] = {int(parts[3]) for parts in got}
    return out


def rows(router):
    "The FDB rows the test wrote, by the last byte of their MAC."
    entries = json.loads(router.cmd_raises("bridge -j fdb show dev vxlan0"))
    return {
        int(entry["mac"][-2:], 16)
        for entry in entries
        if entry["mac"].startswith("00:00:5e:00:54:")
    }


@pytest.mark.parametrize(
    "dev,cleared",
    [("vxlan0", {"vxlan0"}), ("vlan99", {"vlan99"}), ("br0", {"vlan99"})],
)
def test_new_mac(r1, devs, dev, cleared):
    "The neighbors of the devices in cleared go, every other entry stays."
    sh(r1, "ip link set dev %s address %s" % (dev, NEW_MAC))
    logger.info(
        "%s, new MAC of %s: neighbors %s, rows %s",
        r1.cmd_raises("uname -r").strip(),
        dev,
        neighbors(r1),
        rows(r1),
    )
    assert neighbors(r1) == {
        name: set() if name in cleared else set(NEIGHBORS)
        for name in ("vxlan0", "vlan99")
    }
    assert rows(r1) == set(ROWS)
