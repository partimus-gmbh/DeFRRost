#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What zebra and bgpd say of a bridge domain whose SVI is not in the VRF of its tenant, and
what bgpd says of the addresses and MACs that the devices of an L3VNI have or do not have.

r1 is alone. Its tenant red has the L3VNI 3001 and the bridge domains bd-a (VLAN 10,
VNI 110) and bd-b (VLAN 20, VNI 120), all on the VXLAN device vxlan48 in br48.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

VNIS = {10: 110, 20: 120, 301: 3001}
UP = ("Up", None)
OUTSIDE = ("Down", "vrf-mismatch")
ROUTER_ID = "10.10.10.1"
SHARED_MAC = "00:00:5e:00:01:01"
NO_SOURCE = "the VXLAN device has no local address, this is the router ID"


def _vxlan_device(local):
    "The commands that make vxlan48 with the VNIs, local: the option for its address."
    commands = [
        "ip link add vxlan48 type vxlan dstport 4789 %s nolearning external" % local,
        "ip link set dev vxlan48 master br48",
        "bridge link set dev vxlan48 vlan_tunnel on learning off",
        "ip link set dev vxlan48 up",
    ]
    for vid, vni in VNIS.items():
        commands += [
            "bridge vlan add vid %d dev vxlan48" % vid,
            "bridge vlan add dev vxlan48 vid %d tunnel_info id %d" % (vid, vni),
        ]
    return commands


@pytest.fixture(scope="module", name="r1")
def fixture_r1(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    router = tgen.gears["r1"]
    commands = [
        "ip link add red type vrf table 1001",
        "ip link set dev red up",
        "ip link add br48 type bridge stp_state 0 vlan_filtering 1",
        "ip link set dev br48 up",
    ]
    commands += _vxlan_device("local " + ROUTER_ID)
    for vid in VNIS:
        commands += [
            "bridge vlan add vid %d dev br48 self" % vid,
            "ip link add link br48 name vlan%d type vlan id %d" % (vid, vid),
            "ip link set dev vlan%d master red" % vid,
            "ip link set dev vlan%d up" % vid,
            "ip address add 10.2.%d.1/24 dev vlan%d" % (vid % 256, vid),
        ]
    for command in commands:
        router.cmd_raises(command)
    router.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    for vni in (110, 120):
        _expect(lambda v=vni: _both(router, v), (UP, "True"), "VNI %d" % vni)
    yield router
    tgen.stop_topology()


def _expect(get, want, what, count=40, wait=1):
    _, result = topotest.run_and_expect(get, want, count=count, wait=wait)
    assert result == want, "%s: %s, expected %s" % (what, result, want)


def _zebra(router, vni):
    "zebra's word for the VNI: the state and the reason."
    out = router.vtysh_cmd("show evpn vni %d json" % vni, isjson=True) or {}
    return out.get("state"), out.get("downReason")


def _bgpd(router, vni):
    "Whether bgpd has the VNI from zebra."
    command = "show bgp l2vpn evpn vni %d json" % vni
    return (router.vtysh_cmd(command, isjson=True) or {}).get("inKernel")


def _bgpd_reason(router, vni):
    "Why bgpd does not announce all of the VNI, and where to look."
    out = router.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True) or {}
    return out.get("modelReason"), out.get("modelReasonDetail")


def _both(router, vni):
    return _zebra(router, vni), _bgpd(router, vni)


def test_svi_stays_in_the_default_vrf(r1):
    """The SVI of bd-b leaves red, which is there. bd-b goes on for 10 seconds, then zebra
    ends it and says why. bgpd has the VNI while zebra says that it is up."""
    left = time.monotonic()
    r1.cmd_raises("ip link set dev vlan20 nomaster")
    try:
        while time.monotonic() - left < 6:
            result = _both(r1, 120)
            took = time.monotonic() - left
            # an answer that came later can be the one behind the 10 seconds
            if took < 9:
                assert result == (UP, "True"), "bd-b after %.1f s: %s" % (took, result)
            time.sleep(0.5)
        _expect(lambda: _both(r1, 120), (OUTSIDE, "False"), "bd-b outside of red")
        assert _both(r1, 110) == (UP, "True"), "bd-a goes on"
        assert _bgpd_reason(r1, 120) == (
            "not published",
            "zebra has not added it, see show evpn vni 120",
        )
        assert _bgpd_reason(r1, 110) == ("none", None)
        # zebra took back what it said of the bridge domain, its SVI too
        assert _bgpd_said(r1, 120, "svi") == (None,), "a word that zebra does not say"
    finally:
        r1.cmd_raises("ip link set dev vlan20 master red")
    _expect(lambda: _both(r1, 120), (UP, "True"), "bd-b with its SVI in red")


def test_svi_put_into_its_vrf_behind_a_start(r1):
    """zebra starts while the SVI of bd-b is in the default VRF: bd-b is out of service
    from the start. It serves as soon as the SVI is in red, no time has to end."""
    kill_router_daemons(r1.tgen, "r1", ["zebra"])
    r1.cmd_raises("ip link set dev vlan20 nomaster")
    try:
        start_router_daemons(r1.tgen, "r1", ["zebra"])
        _expect(lambda: _both(r1, 110), (UP, "True"), "bd-a behind the start")
        _expect(lambda: _both(r1, 120), (OUTSIDE, "False"), "bd-b behind the start")
    finally:
        r1.cmd_raises("ip link set dev vlan20 master red")
    moved = time.monotonic()
    _expect(lambda: _both(r1, 120), (UP, "True"), "bd-b in red", count=60, wait=0.25)
    took = time.monotonic() - moved
    assert took < 5, "bd-b serves after %.1f s" % took


def _bgpd_said(router, vni, *keys):
    "What bgpd says of the VNI under each of the keys, None for one that is not there."
    out = router.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True) or {}
    return tuple(out.get(key) for key in keys)


def _svi(router, vni):
    "Whether both have the VNI up, and the word of each for its SVI."
    zebra = router.vtysh_cmd("show evpn vni %d json" % vni, isjson=True) or {}
    return _both(router, vni) + (zebra.get("svi"),) + _bgpd_said(router, vni, "svi")


def test_primary_pair_that_no_route_carries(r1):
    """The announcement of the primary address is on. The routes carry the primary pair of
    address and MAC exactly while the SVI has a MAC-VLAN, and bgpd says why they do not.
    """
    keys = ("advertisePip", "primaryNotUsed", "rmac")
    own = r1.cmd_raises("cat /sys/class/net/vlan301/address").strip()
    without = ("Enabled", "no MAC-VLAN on the SVI", own)
    _expect(lambda: _bgpd_said(r1, 3001, *keys), without, "without a MAC-VLAN")
    add = "ip link add mvlan301 link vlan301 address %s type macvlan mode bridge"
    r1.cmd_raises(add % SHARED_MAC)
    try:
        r1.cmd_raises("ip link set dev mvlan301 master red")
        r1.cmd_raises("ip link set dev mvlan301 up")
        _expect(
            lambda: _bgpd_said(r1, 3001, *keys),
            ("Enabled", None, SHARED_MAC),
            "with one",
        )
        assert _bgpd_said(r1, 3001, "sysMac") == (own,)
    finally:
        r1.cmd_raises("ip link del dev mvlan301")
    _expect(lambda: _bgpd_said(r1, 3001, *keys), without, "without it again")


def test_vxlan_device_without_a_local_address(r1):
    """zebra has no address of the VXLAN device: bgpd announces its router ID as the VTEP
    and says so, for the bridge domain and for the L3VNI."""
    keys = ("inKernel", "originatorIp", "originatorIpReason")
    for vni in (110, 3001):
        _expect(
            lambda v=vni: _bgpd_said(r1, v, *keys),
            ("True", ROUTER_ID, None),
            "with one",
        )
    r1.cmd_raises("ip link del dev vxlan48")
    try:
        for vni in (110, 3001):
            _expect(
                lambda v=vni: _bgpd_said(r1, v, "inKernel") != ("True",),
                True,
                "no device",
            )
        for command in _vxlan_device(""):
            r1.cmd_raises(command)
        for vni in (110, 3001):
            _expect(
                lambda v=vni: _bgpd_said(r1, v, *keys),
                ("True", ROUTER_ID, NO_SOURCE),
                "VNI %d without an address" % vni,
            )
    finally:
        r1.cmd_raises("ip link del dev vxlan48")
        for command in _vxlan_device("local " + ROUTER_ID):
            r1.cmd_raises(command)
    for vni in (110, 3001):
        _expect(
            lambda v=vni: _bgpd_said(r1, v, *keys),
            ("True", ROUTER_ID, None),
            "with it again",
        )


def test_both_say_the_same_of_the_svi(r1):
    """bgpd says of the SVI of bd-b what zebra says: routed, none, outside of red. An SVI
    that is made again has another index, and bgpd says the same of it."""

    def expect(word, what):
        _expect(
            lambda: _svi(r1, 120), (UP, "True", word, word), what, count=30, wait=0.25
        )

    make = [
        "ip link add link br48 name vlan20 type vlan id 20",
        "ip link set dev vlan20 master red",
        "ip link set dev vlan20 up",
        "ip address add 10.2.20.1/24 dev vlan20",
    ]
    expect("routed", "in red")
    r1.cmd_raises("ip link set dev vlan20 down")
    expect("none", "down")
    r1.cmd_raises("ip link set dev vlan20 up")
    expect("routed", "up again")
    r1.cmd_raises("ip link set dev vlan20 nomaster")
    try:
        expect("outside of the tenant VRF", "in the default VRF")
    finally:
        r1.cmd_raises("ip link set dev vlan20 master red")
    expect("routed", "back in red")
    r1.cmd_raises("ip link del dev vlan20")
    try:
        expect("none", "without one")
    finally:
        for command in make:
            r1.cmd_raises(command)
    expect("routed", "with another one")
    linked = _bgpd_said(r1, 120, "ipVrf", "ipVrfReason")
    assert linked == ("red", "none"), linked
