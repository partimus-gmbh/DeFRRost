#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The SVI of an L2 instance of zebra: which one of two on its VLAN it has, one in
the VRF of another tenant, and the neighbors that are on an SVI while it is down.
And an L3 instance on the same VLAN, whose SVI is the same.

r1's VNI 300 is on br3. Every test starts with it up and leaves it so.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from stand import (
    L3_VNI,
    alias_seen,
    announced,
    announced_since,
    bounce,
    bridge_row,
    expect,
    mac,
    neighbor,
    same_after_restart,
    seen_down,
    serves,
    sh,
    stands,
    started,
    vxlan,
    withdrawn,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

HOST = "00:00:5e:00:53:%02x"


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = started(request)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    r1 = tgen.gears["r1"]
    expect(serves, r1, 300)
    yield r1
    expect(serves, r1, 300)


@pytest.fixture(name="r2")
def fixture_r2(tgen):
    return tgen.gears["r2"]


def handled(router, text):
    "zebra has read what the kernel has said before."
    sh(router, "ip link set h30 alias " + text)
    expect(alias_seen, router, "h30", text)


@pytest.fixture(name="second")
def fixture_second(r1):
    "A second SVI on VLAN 30, of the other VLAN protocol, up. vlan30 has the lower index."
    sh(
        r1,
        "ip link add link br3 name second type vlan protocol 802.1ad id 30",
        "ip link set second addrgenmode none",
        "ip link set second master RED",
        "ip link set second up",
        "ip link set second alias up",
    )
    expect(alias_seen, r1, "second", "up")
    yield "second"
    r1.run("ip link del second")
    sh(r1, "ip link set vlan30 up")
    bounce(r1, "vlan30")


def test_second_svi_comes(r1, second):
    "The instance has the SVI with the lowest index, not the one that came last."
    assert serves(r1, 300) is None
    same_after_restart(r1, 300)


def test_second_svi_goes(r1, second):
    "The other one goes: the instance has its SVI all the time, and nothing is told."
    before = announced(r1, "vni")
    sh(r1, "ip link set second down")
    expect(seen_down, r1, second)
    assert serves(r1, 300) is None
    assert announced_since(r1, before, 0, 0, "vni") is None


def test_first_svi_goes(r1, second):
    "The one it has goes down: the instance has the other one, and the first one again."
    deleted = announced(r1, "vni")["delete"]
    sh(r1, "ip link set vlan30 down")
    expect(serves, r1, 300, second, count=20)
    same_after_restart(r1, 300)
    sh(r1, "ip link set vlan30 up")
    expect(serves, r1, 300, count=20)
    assert announced(r1, "vni")["delete"] <= deleted


def test_svi_of_another_tenant(r1, r2):
    """The SVI is in the VRF of another tenant than the bridge domain: bgpd would
    not publish the instance, so it is withdrawn, and zebra shows why."""
    address = HOST % 0x81
    sh(r1, "bridge fdb replace %s dev h30 master static vlan 30" % address)
    expect(mac, r2, 300, address, "remote")
    sh(r1, "ip link set vlan30 master BLUE")
    try:
        expect(withdrawn, r1, 300, count=20)
        expect(stands, r1, 300, state="Down", downReason="vrf-mismatch", count=20)
        expect(mac, r2, 300, address, None)
        same_after_restart(r1, 300)
    finally:
        sh(r1, "ip link set vlan30 master RED")
    expect(serves, r1, 300)
    expect(mac, r2, 300, address, "remote")


def host(router, index):
    "A host behind the port of VLAN 30 whose MAC is known, its address and its neighbor's command."
    address, ip = HOST % index, "10.30.0.%d" % index
    sh(router, "bridge fdb replace %s dev h30 master static vlan 30" % address)
    expect(mac, router, 300, address, "local")
    command = "ip neigh replace %s lladdr %s dev vlan30 nud permanent"
    return ip, command % (ip, address)


def test_neighbor_written_while_down(r1, r2):
    """A neighbor is written on an SVI that is down. It is none of the instance until
    the SVI is up: the kernel says nothing of it then."""
    ip, write = host(r1, 0x52)
    sh(r1, "ip link set vlan30 down")
    try:
        expect(stands, r1, 300, svi=None)
        sh(r1, write)
        handled(r1, "written")
        assert neighbor(r1, 300, ip, None) is None
        sh(r1, "ip link set vlan30 up")
        expect(serves, r1, 300)
        expect(neighbor, r1, 300, ip, "local", count=20)
        expect(neighbor, r2, 300, ip, "remote", count=20)
    finally:
        sh(r1, "ip link set vlan30 up")
        r1.run("ip neigh del %s dev vlan30" % ip)


def test_another_device_has_the_name(r1, r2):
    """The SVI gets another name and another device its old one. The instance stands
    on the SVI, with the address of the host on it, and none is on the other device."""
    ip, write = host(r1, 0x54)
    sh(r1, write)
    expect(neighbor, r2, 300, ip, "remote")
    try:
        sh(
            r1,
            "ip link set vlan30 name svi30",
            "ip link add vlan30 type dummy",
            "ip link set vlan30 up",
        )
        handled(r1, "renamed")
        expect(serves, r1, 300, "svi30", count=20)
        expect(neighbor, r1, 300, ip, "local", count=20)
        expect(neighbor, r2, 300, ip, "remote", count=20)
        same_after_restart(r1, 300)
        expect(neighbor, r1, 300, ip, "local", count=20)
    finally:
        r1.run("ip link del vlan30")
        r1.run("ip link set svi30 name vlan30")
    expect(serves, r1, 300, "vlan30")
    expect(neighbor, r2, 300, ip, "remote")
    sh(r1, "ip neigh del %s dev vlan30" % ip)
    expect(neighbor, r2, 300, ip, None)


def no_carrier(router, dev):
    out = router.cmd_raises("cat /sys/class/net/%s/carrier" % dev).strip()
    return None if out == "0" else "%s has a carrier" % dev


def test_neighbor_over_a_lost_carrier(r1, r2):
    """The SVI has no carrier for a time, because no port of its bridge forwards. The
    kernel keeps a permanent neighbor meanwhile and tells nothing of it: the instance
    has it again with the SVI."""
    ip, write = host(r1, 0x53)
    sh(r1, write)
    expect(neighbor, r2, 300, ip, "remote")
    ports = ["bridge link set dev %s state %%d" % dev for dev in ("h30", "vxlan300")]
    sh(r1, *[port % 0 for port in ports])
    try:
        expect(no_carrier, r1, "vlan30")
        assert ip in r1.cmd_raises("ip neigh show dev vlan30 nud permanent")
        expect(neighbor, r1, 300, ip, None, count=20)
        expect(neighbor, r2, 300, ip, None, count=20)
    finally:
        sh(r1, *[port % 3 for port in ports])
    expect(serves, r1, 300)
    expect(neighbor, r1, 300, ip, "local", count=20)
    expect(neighbor, r2, 300, ip, "remote", count=20)
    sh(r1, "ip neigh del %s dev vlan30" % ip)


@pytest.mark.parametrize("first", ["l3", "l2"])
def test_l3_instance_on_the_vlan(r1, r2, first):
    """The VXLAN devices of an L3 and of an L2 instance are in one VLAN, whichever came
    first there. Both have the SVI, and the hosts of the VLAN are those of the L2 one,
    also when the L3 one has gone."""
    here, there, late = HOST % 0x91, HOST % 0x92, HOST % 0x93
    row = "bridge fdb replace %s dev h30 master static vlan 30"
    neigh = "ip neigh replace 10.30.0.91 lladdr %s dev vlan30 nud permanent" % here
    sh(r2, row % there)
    sh(r1, "ip link del vxlan1000", "ip link del vxlan300")
    expect(withdrawn, r1, 300)
    expect(withdrawn, r1, L3_VNI)
    try:
        for kind in ("l3", "l2") if first == "l3" else ("l2", "l3"):
            vni = L3_VNI if kind == "l3" else 300
            vxlan(r1, vni, "br3", 30)
            expect(serves, r1, vni, "vlan30")
        sh(r1, row % here, neigh)
        expect(mac, r2, 300, here, "remote", count=20)
        expect(neighbor, r2, 300, "10.30.0.91", "remote", count=20)
        expect(bridge_row, r1, "vxlan300", there, [30], count=20)
        assert serves(r1, 300, "vlan30") is None
        assert serves(r1, L3_VNI, "vlan30") is None
        same_after_restart(r1, 300, L3_VNI)
        sh(r1, "ip link del vxlan1000")
        expect(withdrawn, r1, L3_VNI)
        sh(r1, row % late)
        expect(mac, r2, 300, late, "remote", count=20)
        expect(mac, r2, 300, here, "remote")
        assert serves(r1, 300) is None
    finally:
        for vni in (300, L3_VNI):
            r1.run("ip link del vxlan%d" % vni)
        r1.run("ip neigh del 10.30.0.91 dev vlan30")
        vxlan(r1, 300, "br3", 30)
        vxlan(r1, L3_VNI, "br9", 99)
    expect(serves, r1, L3_VNI)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
