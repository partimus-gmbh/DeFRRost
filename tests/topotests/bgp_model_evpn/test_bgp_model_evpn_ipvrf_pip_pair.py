#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
advertise-primary-ip of an IP-VRF of a model bgpd (r1: zebra, mgmtd, bgpd
--model) with an address of the other family than the tunnel source and a
MAC: the address and the MAC apply as a pair (bgp_evpn_derive_pip()), so
neither applies and r1's IP prefix routes (RT-5) carry at r2 what they
carry with both unset, the router ID and the SVI's MAC. bgpd logs the
address as not applied once per change, the L3VNI going and coming back
being one.

r1 has the VRF RED (L3VNI 4001, tunnel source 10.0.0.100, the anycast MAC
00:00:5e:00:01:01 on br4001-v0, the subnet 10.10.1.0/24 on red1): the
setting acts where the Router's MAC is an anycast MAC. r2 is an
EVPN peer, the observer.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
ROUTER_ID = "10.0.0.1"
RED_NET = "10.10.1.0"
RED_RD = "10.0.0.1:4001"
RED_VTEP = "10.0.0.100"
RED_VRR = "00:00:5e:00:01:01"
# an IPv6 address for RED's IPv4 tunnel source, with a MAC
RED_OTHER = "2001:db8:2::31"
RED_MAC = "02:00:00:00:00:31"

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": ROUTER_ID,
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}

# the tenant's BGP: its connected subnets as routes of the VRF
REDISTRIBUTE = {
    "address-family": {"ipv4-unicast": {"redistribute": [{"protocol": "connected"}]}}
}


def rt5(net, plen=24):
    "The key of the RT-5 of net (prefixevpn_prefix2str(), lib/prefix.c)."
    return "[5]:[0]:[%d]:[%s]" % (plen, net)


def services(pip=None):
    "The domain dc and RED with the advertise-primary-ip leaves pip."
    ipvrf = {"l3vni": 4001, "ip-prefix-routes": {"ipv4": {"advertise": "enable"}}}
    if pip is not None:
        ipvrf["advertise-primary-ip"] = pip
    red = {
        "name": "RED",
        "domain": [{"name": "dc", "evpn": ipvrf}],
        "frr-bgp:bgp": REDISTRIBUTE,
    }
    return {
        MODULE: {"domain": [{"name": "dc", "transport": {"vxlan": {}}}], "l3vpn": [red]}
    }


def add_vxlan(router):
    "RED's VXLAN device vxlan4001 with the tunnel source RED_VTEP, up in br4001."
    router.cmd_raises(
        "ip link add vxlan4001 type vxlan id 4001 dstport 4789 local %s nolearning"
        % RED_VTEP
    )
    router.cmd_raises("ip link set vxlan4001 master br4001 addrgenmode none")
    router.cmd_raises("ip link set vxlan4001 up")


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    r1.cmd_raises("ip link add br4001 type bridge")
    r1.cmd_raises("ip link set br4001 master RED")
    r1.cmd_raises("ip link set br4001 up")
    add_vxlan(r1)
    r1.cmd_raises("ip link add link br4001 name br4001-v0 type macvlan mode private")
    r1.cmd_raises("ip link set dev br4001-v0 address %s" % RED_VRR)
    r1.cmd_raises("ip link set dev br4001-v0 master RED")
    r1.cmd_raises("ip link set dev br4001-v0 up")
    r1.cmd_raises("ip link add red1 type dummy")
    r1.cmd_raises("ip link set red1 master RED")
    r1.cmd_raises("ip addr add 10.10.1.1/24 dev red1")
    r1.cmd_raises("ip link set red1 up")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_pip_pair/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf_pip_pair/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# what the routers show
#


def vtysh_json(router, cmd):
    """The JSON object of cmd at router; None where the reply is no JSON
    object: no answer is no empty table, a check that reads None fails."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def svi_mac(r1):
    "The MAC of RED's SVI br4001: the primary MAC with the leaves unset."
    return r1.cmd_raises("cat /sys/class/net/br4001/address").strip()


def r2_paths(tgen):
    """The paths of r1's RT-5 of RED_NET under RED_RD at r2, each as its next
    hops and its Router's MAC communities; [] without the route, None where
    r2's bgpd did not answer."""
    out = vtysh_json(
        tgen.gears["r2"], "show bgp l2vpn evpn route detail type prefix json"
    )
    if out is None:
        return None
    entry = out.get(RED_RD)
    route = entry.get(rt5(RED_NET)) if isinstance(entry, dict) else None
    if not isinstance(route, dict):
        return []
    paths = [path for group in route.get("paths", []) for path in group]
    return [
        (
            [n.get("ip") for n in path.get("nexthops", [])],
            [
                c
                for c in path.get("extendedCommunity", {}).get("string", "").split()
                if c.startswith("Rmac:")
            ],
        )
        for path in paths
    ]


def rt5_carries(tgen, nexthop, rmac):
    """A check: r1's RT-5 of RED_NET at r2 has one path, with the next hop
    nexthop and the Router's MAC rmac (None: the route is not at r2)."""

    def check():
        got = r2_paths(tgen)
        if got is None:
            return "no answer of r2's bgpd"
        want = [] if nexthop is None else [([nexthop], ["Rmac:" + rmac])]
        return None if got == want else "RED's RT-5 at r2: %s, not %s" % (got, want)

    return check


def check_session(tgen):
    out = vtysh_json(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json") or {}
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backend(r1):
    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out

    return check


def l3vni_has(r1, **want):
    "A check: bgpd shows the L3VNI 4001 with the fields want."

    def check():
        out = vtysh_json(r1, "show bgp l2vpn evpn vni 4001 json")
        if out is None:
            return "no answer of r1's bgpd"
        got = {key: out.get(key) for key in want}
        return None if got == want else "L3VNI 4001 at r1: %s, not %s" % (got, want)

    return check


def log_length(r1):
    "The length of r1's bgpd log, to read what comes after."
    return len(r1.run("cat %s/bgpd.log" % r1.gearlogdir))


# the line bgpd logs when RED_OTHER is not applied (bgpd/bgp_evpn.c)
NOT_APPLIED = (
    "VRF RED L3VNI 4001: advertise-pip ip %s is not applied: the tunnel source"
    " %s is an IPv4 address" % (RED_OTHER, RED_VTEP)
)


def logged(r1, at, count):
    "A check: r1's bgpd log from the length at on has NOT_APPLIED count times."

    def check():
        text = r1.run("cat %s/bgpd.log" % r1.gearlogdir)[at:]
        got = sum(1 for each in text.splitlines() if NOT_APPLIED in each)
        return None if got == count else "logged %d times, not %d" % (got, count)

    return check


#
# the tests
#


def test_base_instance_and_tenant(tgen):
    "RED with advertise-primary-ip unset: the router ID and the SVI's MAC."
    r1 = tgen.gears["r1"]
    expect(backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    edit_ok(r1, "replace", ROOT, with_base(services(), BASE))
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(l3vni_has(r1, originatorIp=RED_VTEP, rmac=RED_VRR), "RED's anycast MAC")
    expect(rt5_carries(tgen, ROUTER_ID, svi_mac(r1)), "RED as unset", count=90)


def test_address_of_the_other_family_with_a_mac(tgen):
    """An IPv6 address and a MAC at RED: neither applies, r2 sees the router
    ID and the SVI's MAC, bgpd shows the address as not applied and logs it
    once."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    edit_ok(
        r1,
        "replace",
        ROOT,
        with_base(services({"address": RED_OTHER, "mac": RED_MAC}), BASE),
    )
    expect(
        l3vni_has(
            r1,
            sysIPConfigured=RED_OTHER,
            sysIPNotApplied=("the tunnel source %s is an IPv4 address" % RED_VTEP),
        ),
        "the address not applied",
    )
    expect(rt5_carries(tgen, ROUTER_ID, svi_mac(r1)), "RED as unset, the MAC too")
    expect(logged(r1, at, 1), "the line once")


def test_l3vni_gone_and_back_logs_again(tgen):
    """vxlan4001 deleted: RED's RT-5 gone; made again: RED as unset at r2
    again, and bgpd logs the address as not applied a second time."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    r1.cmd_raises("ip link del vxlan4001")
    expect(rt5_carries(tgen, None, None), "RED's RT-5 without its L3VNI")
    add_vxlan(r1)
    expect(l3vni_has(r1, originatorIp=RED_VTEP, rmac=RED_VRR), "RED's L3VNI back")
    expect(rt5_carries(tgen, ROUTER_ID, svi_mac(r1)), "RED as unset again")
    expect(logged(r1, at, 1), "the line again with the L3VNI back")


def test_unset(tgen):
    "advertise-primary-ip unset: the router ID and the SVI's MAC, nothing logged."
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    edit_ok(r1, "replace", ROOT, with_base(services(), BASE))
    expect(l3vni_has(r1, sysIPConfigured=None, sysIPNotApplied=None), "unset")
    expect(rt5_carries(tgen, ROUTER_ID, svi_mac(r1)), "RED as unset")
    expect(logged(r1, at, 0), "a line with the address unset")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
