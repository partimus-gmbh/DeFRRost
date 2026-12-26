#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Hosts of a node with an Ethernet segment that do not speak to the node itself.

h1 is at a port of leaf1 without a segment, no other node can have heard it. Its
MAC/IP route stays as long as the kernel has its neighbor, also when h1 has not
answered for a while (STALE), and it comes when h1 has only asked for its
gateway. A VLAN that leaves the port of the segment at one leaf leaves the host
there to the other leaf.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_mh_common import (
    ES_IF,
    HM_IP,
    HM_IP6,
    HOSTS,
    case_config,
    case_config_loads,
    case_convergence,
    check_host_route,
    expect,
    hm_announce,
    kernel_neigh,
    loss_probe,
    mode1_dataplane,
    ping,
    set_active,
    start,
    stop,
    vip,
    vip6,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# Longer than the kernel calls a neighbor REACHABLE by default (45 s at most)
SILENCE = 100


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode1_dataplane)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    "The cases do not build on each other, one that fails skips no other."
    return get_topogen()


def mac_of(node, dev):
    return node.cmd_raises("cat /sys/class/net/%s/address" % dev).strip()


def test_the_configuration_loads():
    case_config_loads(_tgen())


def test_evpn_convergence():
    case_convergence(_tgen())


def test_config():
    case_config(_tgen(), 1, 2)
    # the kernel's collection takes no row of a silent host, whatever else runs
    for name in ("leaf1", "leaf2"):
        topotest.neigh_gc_stale_time(_tgen().gears[name])


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_silent_single_homed_host_keeps_its_route(family):
    "h1 speaks once to its gateway and not again. leaf1 has a segment, h1 is not on it."
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    ip = HOSTS["h1"]["ip" if family == "ipv4" else "ip6"]
    gateway = vip(200) if family == "ipv4" else vip6(200)
    mac = mac_of(h1, "h1-eth0")

    expect(ping, h1, gateway)
    expect(check_host_route, tgen, "leaf1", 200, ip, mac, None)
    begin = time.monotonic()
    while time.monotonic() - begin < SILENCE:
        gone = check_host_route(tgen, "leaf1", 200, ip, mac, None)
        row = kernel_neigh(leaf1, "vlan200", ip)
        assert gone is None, "%s after %d s, the kernel's row: %s" % (
            gone,
            time.monotonic() - begin,
            row,
        )
        topotest.sleep(1, "h1 stays silent")
    logger.info("the kernel's row at the end: %s", row)


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_silent_single_homed_host_is_reached(family):
    """h1 is silent for as long as the kernel can call it REACHABLE. Then h2 of
    leaf2 sends to it, routed by leaf2: every packet is answered."""
    tgen = _tgen()
    ip = HOSTS["h1"]["ip" if family == "ipv4" else "ip6"]
    gateway = vip(200) if family == "ipv4" else vip6(200)

    expect(ping, tgen.gears["h1"], gateway)
    expect(ping, tgen.gears["h2"], vip(100) if family == "ipv4" else vip6(100))
    topotest.sleep(60, "h1 stays silent")
    logger.info(
        "h1 at leaf1 %s, at leaf2 %s",
        kernel_neigh(tgen.gears["leaf1"], "vlan200", ip),
        kernel_neigh(tgen.gears["leaf2"], "vlan200", ip),
    )
    lost = loss_probe(tgen, "h2", ip, "h1 was silent", 10)
    logger.info("lost: %s", lost)
    assert lost == 0


# argv: device, address of the sender, address it asks for. One broadcast ARP request.
ASK = (
    "import socket, sys; "
    "s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); "
    "s.bind((sys.argv[1], 0)); mac = s.getsockname()[4]; "
    "s.send(bytes([255] * 6) + mac + bytes([8, 6, 0, 1, 8, 0, 6, 4, 0, 1]) + mac"
    " + socket.inet_aton(sys.argv[2]) + bytes(6) + socket.inet_aton(sys.argv[3]))"
)


def test_host_that_asked_for_its_gateway_has_a_route():
    """h1 asks for its gateway with a new address, and nobody sends to that. The
    kernel has its neighbor from the request."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    mac = mac_of(h1, "h1-eth0")

    h1.cmd_raises("ip addr add 10.0.200.77/24 dev h1-eth0")
    h1.cmd_raises('%s -c "%s" h1-eth0 10.0.200.77 %s' % (sys.executable, ASK, vip(200)))
    begin, gone, row = time.monotonic(), "", None
    while gone is not None and time.monotonic() - begin < 20:
        topotest.sleep(1, "the route of the new address")
        gone = check_host_route(tgen, "leaf1", 200, "10.0.200.77", mac, None)
        row = kernel_neigh(leaf1, "vlan200", "10.0.200.77")
    assert row, "the kernel has no neighbor from the request"
    assert gone is None, "%s, the kernel's row: %s" % (gone, row)


@pytest.mark.parametrize("target", [HM_IP, HM_IP6])
def test_vlan_leaves_the_port_of_one_leaf(target):
    "hm is behind leaf2 alone for VLAN 100 then, and h1 of leaf1 reaches it there."
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]

    set_active(tgen, "leaf2")
    hm_announce(tgen)
    expect(ping, tgen.gears["h1"], target)
    leaf1.cmd_raises("bridge vlan del dev %s vid 100" % ES_IF)
    try:
        topotest.sleep(5, "the leaves tell each other")
        lost = loss_probe(tgen, "h1", target, "VLAN 100 left leaf1's port", 10)
        fdb = leaf1.cmd_raises("bridge -j fdb show br bridge vlan 100")
        logger.info("leaf1's rows of VLAN 100: %s", fdb)
    finally:
        leaf1.cmd_raises("bridge vlan add dev %s vid 100 pvid untagged" % ES_IF)
    assert lost == 0
