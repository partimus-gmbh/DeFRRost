#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
When the kernel takes a frame through a VXLAN device in a bridge. No daemon
runs: the hosts and the VTEPs have static entries.

- With VLAN filtering a VLAN passes no frame in the states disabled, listening,
  learning and blocking, into the tunnel or out of it. This holds for a device
  for one VNI and for a single device.
- Without VLAN filtering a single device passes no frame, into the tunnel or
  out of it. A device for one VNI passes every frame, whatever the state of its
  VLAN.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import Topogen
from stand import LO, add_hosts, devices, enslave_hosts, sh

pytestmark = [pytest.mark.evpn]

STATES = ("disabled", "listening", "learning", "blocking")


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    def topology(tgen):
        for name in ("r1", "r2"):
            tgen.add_router(name)
        tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth0", "r2-eth0")
        add_hosts(tgen)

    tgen = Topogen(topology, request.module.__name__)
    tgen.start_topology()
    r1, r2, h1, h2 = [tgen.gears[name] for name in ("r1", "r2", "h1", "h2")]
    for router, other in ((r1, r2), (r2, r1)):
        own, peer = router.name[1:], other.name[1:]
        sh(
            router,
            "ip addr add %s/32 dev lo" % LO[router.name],
            "ip addr add 192.168.1.%s/24 dev %s-eth0" % (own, router.name),
            "ip link set %s-eth0 up" % router.name,
            "ip route add %s/32 via 192.168.1.%s" % (LO[other.name], peer),
        )
    devices(r1, r2)
    enslave_hosts(r1, r2)
    for host, other in ((h1, h2), (h2, h1)):
        sh(
            host,
            "ip neigh replace %s lladdr %s dev eth0 nud permanent"
            % (address(other), mac_of(other)),
        )
    row = "bridge fdb append %s dev %s self permanent dst %s %s"
    sh(r1, row % (mac_of(h2), "vxlan100", LO["r2"], ""))
    sh(r2, row % (mac_of(h1), "vxlan0", LO["r1"], "src_vni 100"))
    for router, dev, port, far, near in (
        (r1, "vxlan100", "r1-h1", h2, h1),
        (r2, "vxlan0", "r2-h2", h1, h2),
    ):
        for host, behind in ((far, dev), (near, port)):
            for vlan in ("", "vlan 10"):
                sh(
                    router,
                    "bridge fdb replace %s dev %s master static %s"
                    % (mac_of(host), behind, vlan),
                )
    yield tgen
    tgen.stop_topology()


def address(host):
    return "10.10.0.1%s" % host.name[1:]


def mac_of(host):
    return host.cmd_raises("cat /sys/class/net/eth0/address").strip()


def echos(host):
    "How many echo requests the host has got."
    lines = host.cmd_raises("grep ^Icmp: /proc/net/snmp").splitlines()
    names, values = [line.split() for line in lines]
    return int(values[names.index("InEchos")])


def passes(source, target):
    "Whether a frame of source gets to target, the way back is not asked."
    before = echos(target)
    source.cmd("ping -c 3 -i 0.2 -W 1 %s" % address(target))
    return echos(target) - before == 3


def ways(tgen):
    h1, h2 = tgen.gears["h1"], tgen.gears["h2"]
    return passes(h1, h2), passes(h2, h1)


DEVS = {"r1": "vxlan100", "r2": "vxlan0"}


def set_state(router, state):
    sh(
        router,
        "bridge vlan set dev %s vid 10 state %s" % (DEVS[router.name], state),
    )


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("name", list(DEVS))
def test_state_of_vlan(tgen, name, state):
    router = tgen.gears[name]
    assert ways(tgen) == (True, True)
    set_state(router, state)
    try:
        assert ways(tgen) == (False, False)
    finally:
        set_state(router, "forwarding")
    assert ways(tgen) == (True, True)


def test_single_device_without_filtering(tgen):
    "A frame gets neither into a tunnel nor out of one."
    r2 = tgen.gears["r2"]
    assert ways(tgen) == (True, True)
    sh(r2, "ip link set br0 type bridge vlan_filtering 0")
    try:
        assert ways(tgen) == (False, False)
    finally:
        sh(r2, "ip link set br0 type bridge vlan_filtering 1")
    assert ways(tgen) == (True, True)


@pytest.mark.parametrize("state", ("forwarding",) + STATES)
def test_device_for_one_vni_without_filtering(tgen, state):
    r1 = tgen.gears["r1"]
    set_state(r1, state)
    sh(r1, "ip link set br0 type bridge vlan_filtering 0")
    try:
        assert ways(tgen) == (True, True)
    finally:
        sh(r1, "ip link set br0 type bridge vlan_filtering 1")
        set_state(r1, "forwarding")
