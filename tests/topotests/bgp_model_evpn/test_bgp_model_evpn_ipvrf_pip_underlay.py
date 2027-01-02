#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The IPv6 primary address of an IP-VRF of a model bgpd (r1: zebra, mgmtd,
bgpd --model) whose EVPN runs in a VRF other than the default one: the
domain dc runs over the vrf entry underlay, the EVPN instance is its BGP.

For an IPv6 tunnel source the primary address is a global IPv6 address
of the loopback of the VRF EVPN runs in, other than the tunnel source
(bgp_evpn_derive_pip(), bgpd/bgp_evpn.c). In the VRF underlay that
loopback is the VRF device underlay. An address of it added or removed
derives the primary address again (bgp_evpn_handle_pip_ip_change()). The
lo of the default VRF has a global IPv6 address too: it is not the
primary address, and its changes move nothing.

r1 has the IP-VRF BLUE (L3VNI 4002, the IPv6 tunnel source
2001:db8:100::100 on the device underlay, the anycast MAC
00:00:5e:00:01:02 on br4002-v0). advertise-primary-ip is unset.

The tests run in order and each starts from the state the one before left.
"""

import os

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

UNDERLAY = "underlay"
UNDERLAY_TABLE = 1001
BLUE_VNI = 4002
BLUE_VTEP = "2001:db8:100::100"
BLUE_VRR = "00:00:5e:00:01:02"
# the global IPv6 addresses of the device underlay beside the tunnel source
UNDERLAY_PRIMARY = "2001:db8:2::1"
UNDERLAY_OTHER = "2001:db8:3::1"
# the global IPv6 addresses of lo of the default VRF
DEFAULT_LO = "2001:db8:9::1"
DEFAULT_LO_OTHER = "2001:db8:9::2"


def address(router, addr, dev, add=True):
    "The IPv6 address addr/128 added to dev, or removed."
    if add:
        router.cmd_raises("ip -6 addr add %s/128 dev %s nodad" % (addr, dev))
    else:
        router.cmd_raises("ip -6 addr del %s/128 dev %s" % (addr, dev))


def build_topo(tgen):
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add %s type vrf table %d" % (UNDERLAY, UNDERLAY_TABLE))
    r1.cmd_raises("ip link set %s up" % UNDERLAY)
    r1.cmd_raises("ip link set r1-eth0 master %s" % UNDERLAY)
    r1.cmd_raises("ip link set r1-eth0 up")
    address(r1, BLUE_VTEP, UNDERLAY)
    address(r1, UNDERLAY_PRIMARY, UNDERLAY)
    address(r1, DEFAULT_LO, "lo")
    r1.cmd_raises("ip link add BLUE type vrf table 20")
    r1.cmd_raises("ip link set BLUE up")
    r1.cmd_raises("ip link add br%d type bridge" % BLUE_VNI)
    r1.cmd_raises("ip link set br%d master BLUE" % BLUE_VNI)
    r1.cmd_raises("ip link set br%d up" % BLUE_VNI)
    r1.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s dev r1-eth0"
        " nolearning" % (BLUE_VNI, BLUE_VNI, BLUE_VTEP)
    )
    r1.cmd_raises(
        "ip link set vxlan%d master br%d addrgenmode none" % (BLUE_VNI, BLUE_VNI)
    )
    r1.cmd_raises("ip link set vxlan%d up" % BLUE_VNI)
    r1.cmd_raises(
        "ip link add link br%d name br%d-v0 type macvlan mode private"
        % (BLUE_VNI, BLUE_VNI)
    )
    r1.cmd_raises("ip link set dev br%d-v0 address %s" % (BLUE_VNI, BLUE_VRR))
    r1.cmd_raises("ip link set dev br%d-v0 master BLUE" % BLUE_VNI)
    r1.cmd_raises("ip link set dev br%d-v0 up" % BLUE_VNI)
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_pip_underlay/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def primary_ip(r1, want):
    """A check: bgpd has BLUE's L3VNI with an anycast MAC and want as the
    primary address in use (sysIP of `show bgp l2vpn evpn vni 4002 json`)."""

    def check():
        out = r1.vtysh_json("show bgp l2vpn evpn vni %d json" % BLUE_VNI)
        if not isinstance(out, dict) or "sysIP" not in out:
            return "no L3VNI %d at r1: %s" % (BLUE_VNI, out)
        if out.get("originatorIp") != BLUE_VTEP:
            return "L3VNI %d tunnel source %s" % (BLUE_VNI, out.get("originatorIp"))
        if out["sysIP"] != want:
            return "L3VNI %d primary address %s, not %s" % (
                BLUE_VNI,
                out["sysIP"],
                want,
            )
        return None

    return check


def test_primary_ip_of_the_underlay_loopback(tgen):
    """BLUE's primary address is the address of the device underlay beside
    the tunnel source, not the one of lo of the default VRF."""
    r1 = tgen.gears["r1"]
    expect(primary_ip(r1, UNDERLAY_PRIMARY), "BLUE", count=90)


def test_primary_ip_follows_the_underlay_loopback(tgen):
    """Another address added to the device underlay and the primary one
    removed: the other one is BLUE's primary address. An address added to
    lo of the default VRF and its address removed: it stays."""
    r1 = tgen.gears["r1"]
    address(r1, UNDERLAY_OTHER, UNDERLAY)
    address(r1, UNDERLAY_PRIMARY, UNDERLAY, add=False)
    expect(primary_ip(r1, UNDERLAY_OTHER), "the address of underlay removed")
    address(r1, DEFAULT_LO_OTHER, "lo")
    address(r1, DEFAULT_LO, "lo", add=False)
    # the address of lo moved nothing: an address of underlay moves it after
    address(r1, UNDERLAY_PRIMARY, UNDERLAY)
    address(r1, UNDERLAY_OTHER, UNDERLAY, add=False)
    expect(primary_ip(r1, UNDERLAY_PRIMARY), "the address of underlay back")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
