#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which source address and which UDP port the packets of a VXLAN device have,
and what the kernel says of both. No daemon runs.

r1 has the device, r2 one that learns: what r2 learns for the MAC address of
r1's device is the outer source address of its frames, and it learns nothing
from frames to another port.

- Every device has a port, also one made without: 8472 then, which a peer on
  4789 does not hear.
- A living device takes another source address and no other port.
- Without a source address the kernel takes the one of the route to the peer.
- With a source address that no interface has the device is up and sends
  nothing.
- An IPv4-mapped source address stays an IPv6 one and reaches no IPv4 peer.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.evpn]

MAC = "00:00:5e:00:53:01"
ZERO_MAC = "00:00:00:00:00:00"
VNI = 100


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name], nodeif=name + "-eth0")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip addr add 10.0.0.1/24 dev r1-eth0")
    r1.cmd_raises("ip addr add 10.0.0.11/32 dev r1-eth0")
    r1.cmd_raises("ip link set r1-eth0 up")
    r2.cmd_raises("ip addr add 10.0.0.2/24 dev r2-eth0")
    r2.cmd_raises("ip link set r2-eth0 up")
    r2.cmd_raises("ip link add vx type vxlan id %d dstport 4789 local 10.0.0.2" % VNI)
    r2.cmd_raises("ip link set vx up")


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture
def r1():
    router = get_topogen().gears["r1"]
    yield router
    router.run("ip link del vx")
    router.run("ip route del 10.0.0.2/32")


def _device(r1, data):
    r1.cmd_raises("ip link add vx address %s type vxlan %s nolearning" % (MAC, data))


def _facts(r1):
    "Port and source address as the kernel tells them"
    link = json.loads(r1.cmd_raises("ip -j -d link show vx"))[0]
    data = link["linkinfo"]["info_data"]
    return data.get("port"), data.get("local", data.get("local6"))


def _heard(r1):
    "From which address r2 hears r1's device, None if it does not"
    r2 = get_topogen().gears["r2"]
    r2.run("bridge fdb del %s dev vx self" % MAC)
    r1.run("ping -c 1 -W 1 172.16.0.2")
    rows = json.loads(r2.cmd_raises("bridge -j fdb show dev vx") or "[]")
    return next((row.get("dst") for row in rows if row["mac"] == MAC), None)


def _start(r1):
    r1.cmd_raises("ip link set vx up")
    r1.cmd_raises("ip addr add 172.16.0.1/24 dev vx")
    r1.cmd_raises("bridge fdb append %s dev vx dst 10.0.0.2" % ZERO_MAC)


def _expect_heard(r1, want):
    ok, got = topotest.run_and_expect(
        functools.partial(_heard, r1), want, count=5, wait=1
    )
    assert ok, "r2 hears r1's device from %s, not %s" % (got, want)


@pytest.mark.parametrize(
    "data, facts, heard",
    [
        ("dstport 4789 local 10.0.0.11", (4789, "10.0.0.11"), "10.0.0.11"),
        ("dstport 4789", (4789, None), "10.0.0.1"),
        ("local 10.0.0.11", (8472, "10.0.0.11"), None),
        ("dstport 4789 local 10.9.9.9", (4789, "10.9.9.9"), None),
        ("dstport 4789 local 127.0.0.1", (4789, "127.0.0.1"), None),
        ("dstport 4789 local 255.255.255.255", (4789, "255.255.255.255"), None),
    ],
    ids=["both", "no-source", "no-port", "of-nobody", "loopback", "broadcast"],
)
def test_source_and_port_of_the_packets(r1, data, facts, heard):
    _device(r1, "id %d %s" % (VNI, data))
    assert _facts(r1) == facts
    _start(r1)
    _expect_heard(r1, heard)


def test_source_follows_the_route(r1):
    "A device without a source address: the route to the peer names it"
    _device(r1, "id %d dstport 4789" % VNI)
    _start(r1)
    _expect_heard(r1, "10.0.0.1")
    r1.cmd_raises("ip route add 10.0.0.2/32 dev r1-eth0 src 10.0.0.11")
    _expect_heard(r1, "10.0.0.11")


def test_mapped_source_is_an_ipv6_one(r1):
    _device(r1, "id %d dstport 4789 local ::ffff:10.0.0.1" % VNI)
    assert _facts(r1) == (4789, "::ffff:10.0.0.1")
    r1.cmd_raises("ip link set vx up")
    r1.cmd_raises("ip addr add 172.16.0.1/24 dev vx")
    out = r1.run("bridge fdb append %s dev vx dst 10.0.0.2 2>&1" % ZERO_MAC)
    assert "not supported" in out, "an IPv4 peer on the device: %s" % out
    _expect_heard(r1, None)


@pytest.mark.parametrize("data", ["id %d" % VNI, "external"], ids=["vni", "single"])
def test_living_device_takes_an_address_and_no_port(r1, data):
    _device(r1, data)
    assert _facts(r1) == (8472, None)
    r1.cmd_raises("ip link set vx up")
    r1.cmd_raises("ip link set vx type vxlan local 10.0.0.11")
    assert _facts(r1) == (8472, "10.0.0.11")
    out = r1.run("ip link set vx type vxlan dstport 4789 2>&1")
    assert "Cannot change port" in out, out
    assert _facts(r1) == (8472, "10.0.0.11")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
