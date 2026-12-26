# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A bridge domain whose tenant has no VRF device: layer 2 goes on, only its link
to the tenant ends.

The VRF device t1 of pe1 is deleted. The kernel puts the SVI of bd100 into the
default VRF first and takes the VRF away last. bd100 stays published as a
bridge domain that is not routed: frames between its hosts arrive both ways,
what bgpd told zebra stays and follows the hosts that move, the peers keep the
routes of pe1 without what the tenant adds to them. The same after a start of
bgpd or zebra while the VRF is away. When the VRF is back with the SVI in it,
all is as before, and no frame was lost on the way.

And what must not change: an SVI in another VRF that exists is wrong, whether
the tenant's VRF is there or not, and so is one that stays in the default VRF
when the tenant's VRF is back. The bridge domain is not published then: zebra
ends its VNI in the first case, bgpd withholds it in the second.

Topology: remote_end_common.py, br100 is the SVI of its bridge vb100. Every
test starts from the whole state.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import get_topogen
from remote_end_common import (
    COMPLETE,
    IPS,
    MACS,
    QUIET,
    SHARED,
    VTEP,
    arrived,
    bd100_at_bgpd,
    bd100_down_at_zebra,
    becomes,
    begin,
    complete,
    echoes,
    expect,
    has_routes_of,
    holds,
    keeps,
    remote,
    start,
    start_bgpd,
    stop_bgpd,
    svi_vrf,
    tenant_vrf,
    told,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# the ways of frames in the VLAN between pe1 and others: receiver, sender, to all
WAYS = {
    "h1 to h4": ("h4", "h1", False),
    "h4 to h1": ("h1", "h4", False),
    "h1 to all, at h4": ("h4", "h1", True),
    "h4 to all, at h1": ("h1", "h4", True),
    "hs to h4": ("h4", "hs", False),
}
ALL_ARRIVE = {way: 3 for way in WAYS}


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    yield from start(request.module)


@pytest.fixture(autouse=True)
def fixture_begin(tgen):
    # the MAC address that moved to pe4, if it did
    tgen.gears["pe4"].cmd("bridge fdb del %s dev pe4-eth1 master" % MACS["m2"])
    tenant_vrf(True)
    begin()


def frames():
    "How many of three frames arrive on each of WAYS"
    return {way: arrived(*how) for way, how in WAYS.items()}


def vrf_known(name):
    "Whether pe1's zebra has the VRF device name"
    return any(
        line.split()[:2] == ["vrf", name] and "inactive" not in line
        for line in _pe1().vtysh_cmd("show vrf").splitlines()
    )


def _pe1():
    return get_topogen().gears["pe1"]


def _routes_of_pe1(pe, kind):
    "The EVPN routes of the type kind that pe has under an RD of pe1"
    shown = pe.vtysh_cmd("show bgp l2vpn evpn route type %s json" % kind, isjson=True)
    return {
        prefix: route
        for rd, routes in shown.items()
        if rd.startswith(VTEP["pe1"] + ":") and isinstance(routes, dict)
        for prefix, route in routes.items()
        if prefix.startswith("[")
    }


def published(tgen):
    """What pe4 has of pe1's bd100: its flood address, the MAC address and the
    IP address of h1, and the segment of hs in it"""
    pe4 = tgen.gears["pe4"]
    macip = _routes_of_pe1(pe4, "macip")
    return {
        "VTEP": has_routes_of(pe4, "pe1"),
        "MAC of h1": any("[%s]" % MACS["h1"] in prefix for prefix in macip),
        "IP of h1": any(
            "[%s]" % MACS["h1"] in prefix and "[%s]" % IPS["h1"] in prefix
            for prefix in macip
        ),
        "segment": any(
            prefix.startswith("[1]:[0]:[%s]" % SHARED)
            for prefix in _routes_of_pe1(pe4, "ead")
        ),
    }


PUBLISHED = {"VTEP": True, "MAC of h1": True, "IP of h1": True, "segment": True}


def router_mac_of_h1(tgen):
    "Whether the route of h1's IP address at pe4 has the router MAC of a tenant"
    found = [
        "Rmac" in json.dumps(route)
        for prefix, route in _routes_of_pe1(tgen.gears["pe4"], "macip").items()
        if "[%s]" % IPS["h1"] in prefix
    ]
    return found[0] if found else "no route"


def _away():
    "The tenant's VRF is gone, at zebra too"
    tenant_vrf(False)
    expect(functools.partial(vrf_known, "t1"), False, "the VRF t1 at zebra")


def _hosts_speak(tgen):
    "The hosts at pe1 ask for their gateway, whose address the SVI still has"
    for host in ("h1", "hs"):
        expect(
            lambda h=host: " 0% packet loss"
            in tgen.gears[h].cmd("ping -c 1 -W 1 10.10.100.1"),
            True,
            "%s reaches the SVI" % host,
        )


def _start_again(tgen, daemon):
    "daemon of pe1 ends and starts, and has all that is there"
    if daemon == "bgpd":
        stop_bgpd()
        start_bgpd()
        return
    pe1 = tgen.gears["pe1"]
    pe1.killDaemons([daemon])
    pe1.startDaemons([daemon])
    config_loads_ok(pe1)


def test_frames_while_the_vrf_is_away():
    "Frames in the VLAN arrive both ways, to one host and to all."
    _away()
    becomes(frames, ALL_ARRIVE, "frames in the VLAN")


def test_remote_state_while_the_vrf_is_away():
    "zebra and the kernel keep what bgpd told of the VNI."
    _away()
    holds(told, remote(), "what pe1 was told", count=30)


def test_routes_while_the_vrf_is_away(tgen):
    """The peers keep the routes of the bridge domain, without the router MAC
    of the tenant, and bd100 is linked to no IP-VRF."""
    expect(lambda: router_mac_of_h1(tgen), True, "the router MAC in h1's route")
    expect(functools.partial(bd100_at_bgpd, "ipVrf"), "T1", "the link of bd100")
    _away()
    _hosts_speak(tgen)
    holds(lambda: published(tgen), PUBLISHED, "bd100 of pe1 at pe4", count=30)
    expect(lambda: router_mac_of_h1(tgen), False, "the router MAC in h1's route")
    expect(functools.partial(bd100_at_bgpd, "ipVrf"), "", "the link of bd100")


@pytest.mark.parametrize("daemon", ["bgpd", "zebra"])
def test_frames_after_a_start_without_the_vrf(tgen, daemon):
    "bgpd or zebra starts while the VRF is away: frames arrive both ways."
    _away()
    _start_again(tgen, daemon)
    _hosts_speak(tgen)
    expect(lambda: published(tgen), PUBLISHED, "bd100 of pe1 at pe4", count=90)
    expect(told, remote(), "what pe1 was told", count=60)
    becomes(frames, ALL_ARRIVE, "frames in the VLAN")


def _vteps_of_m2():
    "The VTEPs that pe1's kernel sends frames for m2 to"
    rows = json.loads(_pe1().cmd_raises("bridge -j fdb show dev vxlan100") or "[]")
    return sorted(
        {row["dst"] for row in rows if row["mac"] == MACS["m2"] and "dst" in row}
    )


def test_a_host_moves_while_the_vrf_is_away(tgen):
    "A MAC address moves from pe2 to pe4: pe1's kernel sends to pe4."
    expect(_vteps_of_m2, [VTEP["pe2"]], "the VTEP of m2")
    _away()
    pe, port = QUIET["m2"]
    tgen.gears[pe].cmd_raises("bridge fdb del %s dev %s master" % (MACS["m2"], port))
    tgen.gears["pe4"].cmd_raises(
        "bridge fdb replace %s dev pe4-eth1 master dynamic" % MACS["m2"]
    )
    expect(
        lambda: has_routes_of(tgen.gears["pe2"], "m2"), True, "the route of m2 at pe2"
    )
    holds(_vteps_of_m2, [VTEP["pe4"]], "the VTEP of m2", count=30)


def test_the_vrf_comes_back(tgen):
    "The VRF is back with the SVI in it: the link and all of the tenant's too."
    _away()
    tenant_vrf(True)
    _hosts_speak(tgen)
    expect(functools.partial(bd100_at_bgpd, "ipVrf"), "T1", "the link of bd100")
    expect(complete, COMPLETE, "all of pe1's state", count=150)
    expect(lambda: router_mac_of_h1(tgen), True, "the router MAC in h1's route")


def test_no_frame_is_lost_on_the_way(tgen):
    """h4 sends to h1 ten times a second while the VRF goes, for a while after
    it, and while it comes back: every frame arrives."""
    before = echoes("h1")
    ping = tgen.gears["h4"].popen(
        ["ping", "-i", "0.1", "-c", "400", "-W", "1", IPS["h1"]]
    )
    try:
        topotest.sleep(2, "frames before the change")
        _away()
        topotest.sleep(14, "frames without the VRF")
        tenant_vrf(True)
        ping.wait(timeout=90)
    finally:
        if ping.poll() is None:
            ping.terminate()
            ping.wait()
    came = echoes("h1") - before
    assert came == 400, "%d of 400 frames of h4 arrived at h1" % came


@pytest.mark.parametrize("tenant", [True, False], ids=["vrf-there", "vrf-away"])
def test_an_svi_in_another_vrf_is_wrong(tgen, tenant):
    """The SVI is in the VRF t2, which exists: bd100 is not published, also
    when the tenant's own VRF is away."""
    pe1 = tgen.gears["pe1"]
    pe1.cmd_raises("ip link add t2 type vrf table 1002 && ip link set t2 up")
    try:
        svi_vrf("t2")
        if not tenant:
            _away()
        expect(bd100_down_at_zebra, "vrf-mismatch", "bd100")
        keeps(bd100_down_at_zebra, "vrf-mismatch", "bd100")
        expect(functools.partial(bd100_at_bgpd, "inKernel"), "False", "bd100")
        expect(
            lambda: has_routes_of(tgen.gears["pe4"], "pe1"), False, "pe1's VTEP at pe4"
        )
    finally:
        tenant_vrf(True)
        svi_vrf("t1")
        pe1.cmd_raises("ip link del t2")


def test_an_svi_left_behind_is_wrong(tgen):
    """The tenant's VRF is back and the SVI stays in the default VRF: bd100 is
    not published any more."""
    _away()
    tenant_vrf(True, svi=False)
    expect(functools.partial(vrf_known, "t1"), True, "the VRF t1 at zebra")
    expect(bd100_down_at_zebra, "vrf-mismatch", "bd100")
    keeps(bd100_down_at_zebra, "vrf-mismatch", "bd100")
    expect(functools.partial(bd100_at_bgpd, "inKernel"), "False", "bd100")
    expect(lambda: has_routes_of(tgen.gears["pe4"], "pe1"), False, "pe1's VTEP at pe4")
