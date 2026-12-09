#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
advertise-primary-ip of the IP-VRFs of a model bgpd (r1: zebra, mgmtd,
bgpd --model), seen at r2 in the next hop and the Router's MAC of r1's IP
prefix routes (RT-5).

The setting acts only where the tenant's Router's MAC is an anycast (VRR)
MAC: zebra announces one when a macvlan device on the L3VNI's SVI is up
(zl3vni_get_vrr_rmac(), zebra/zebra_vxlan.c). Then a route carries, with
the setting on, the primary address and MAC; off, or on without a primary
address of the tunnel source's family, the tunnel source and the anycast
MAC (bgp_evpn_fill_rmac_nh_to_attr(), bgpd/bgp_evpn.c). Unset, the primary
address is the base instance's router ID for an IPv4 tunnel source, and a
global IPv6 address of the loopback of the default VRF other than the
tunnel source for an IPv6 one, and the primary MAC is the SVI's MAC
(bgp_evpn_derive_pip()). An address of that loopback
added or removed derives the IPv6 primary address again and advertises the
routes again (bgp_evpn_handle_pip_ip_change()).

The configured address takes either family. It applies while it has the
family of the tunnel source; otherwise the routes carry what they carry
with the address and the MAC unset, bgpd shows the address as not applied
with the reason (sysIPConfigured and sysIPNotApplied of `show bgp l2vpn
evpn vni <l3vni> json`, bgp_evpn_pip_ip_not_applied()) and logs it once
per change. The family of the tunnel source is known while zebra
announces the L3VNI, and it changes with the VXLAN device made again. An
unspecified, limited broadcast, loopback, multicast or link-local address
is refused at the commit (bgp_evpn_primary_ip_usable(),
bgpd/bgp_model_rules.c).

r1 has the VRFs RED (L3VNI 4001, tunnel source 10.0.0.100, the anycast MAC
00:00:5e:00:01:01 on br4001-v0, the subnet 10.10.1.0/24 on red1) and BLUE
(L3VNI 4002, tunnel source 2001:db8:100::100, the anycast MAC
00:00:5e:00:01:02 on br4002-v0, the subnet 10.10.2.0/24 on blue1). Both
tunnel sources sit on lo beside the router ID 10.0.0.1. r2 is an
EVPN peer, the observer.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edit_refused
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
BLUE_NET = "10.10.2.0"
RED_RD = "10.0.0.1:4001"
BLUE_RD = "10.0.0.1:4002"
RED_VTEP = "10.0.0.100"
BLUE_VTEP = "2001:db8:100::100"
RED_VRR = "00:00:5e:00:01:01"
BLUE_VRR = "00:00:5e:00:01:02"
# the global IPv6 address of lo that arrives late: BLUE's primary address
BLUE_PRIMARY = "2001:db8:2::1"
# the text of bgpd/bgp_model.h behind the path of a refused address
PIP_ADDRESS = (
    "remote VTEPs encapsulate towards the primary address: write a unicast"
    " address that is not unspecified, broadcast, loopback or link-local"
)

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


def tenant(name, l3vni, pip=None):
    """The l3vpn name on the VRF name: its IP-VRF in dc with l3vni,
    advertise enable and the advertise-primary-ip leaves pip (None: no
    container), its BGP redistributing its connected subnet."""
    ipvrf = {"l3vni": l3vni, "ip-prefix-routes": {"ipv4": {"advertise": "enable"}}}
    if pip is not None:
        ipvrf["advertise-primary-ip"] = pip
    return {
        "name": name,
        "domain": [{"name": "dc", "evpn": ipvrf}],
        "frr-bgp:bgp": REDISTRIBUTE,
    }


def services(red_pip=None, blue_pip=None):
    "The domain dc, RED and BLUE with their advertise-primary-ip leaves."
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
            "l3vpn": [tenant("RED", 4001, red_pip), tenant("BLUE", 4002, blue_pip)],
        }
    }


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


def add_vxlan(router, vni, local):
    """The VXLAN device vxlan<vni> with the tunnel source local, up in the
    bridge br<vni>: the L3VNI vni exists for zebra."""
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, local)
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_l3vni(router, vni, vrf, local, vrr_mac):
    """The L3VNI vni of vrf: VXLAN device vxlan<vni> with the tunnel source
    local in the bridge br<vni>, the SVI, and the macvlan br<vni>-v0 on it
    with the anycast MAC vrr_mac."""
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises("ip link set br%d up" % vni)
    add_vxlan(router, vni, local)
    router.cmd_raises(
        "ip link add link br%d name br%d-v0 type macvlan mode private" % (vni, vni)
    )
    router.cmd_raises("ip link set dev br%d-v0 address %s" % (vni, vrr_mac))
    router.cmd_raises("ip link set dev br%d-v0 master %s" % (vni, vrf))
    router.cmd_raises("ip link set dev br%d-v0 up" % vni)


def add_subnet(router, name, vrf, address):
    "A dummy device name in vrf with address: a connected subnet of the VRF."
    router.cmd_raises("ip link add %s type dummy" % name)
    router.cmd_raises("ip link set %s master %s" % (name, vrf))
    router.cmd_raises("ip addr add %s dev %s" % (address, name))
    router.cmd_raises("ip link set %s up" % name)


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
    add_vrf(r1, "RED", 10)
    add_vrf(r1, "BLUE", 20)
    add_l3vni(r1, 4001, "RED", RED_VTEP, RED_VRR)
    add_l3vni(r1, 4002, "BLUE", BLUE_VTEP, BLUE_VRR)
    add_subnet(r1, "red1", "RED", "10.10.1.1/24")
    add_subnet(r1, "blue1", "BLUE", "10.10.2.1/24")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_pip/r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf_pip/r2/frr.conf"), extra_daemons=[("bgpd", "--model")]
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


def svi_mac(r1, vni):
    "The MAC of the SVI br<vni> of r1: the primary MAC when the leaf is unset."
    return r1.cmd_raises("cat /sys/class/net/br%d/address" % vni).strip()


# What r2_paths() gives where r2 printed no EVPN table (a failed show, no
# EVPN instance): bgpd prints the count of prefixes with every table
NO_TABLE = "no EVPN table at r2"


def r2_paths(tgen, net, rd):
    """The paths of r1's RT-5 of net under rd at r2, each as its next hops
    and its Router's MAC communities; None without the route, NO_TABLE
    without the table."""
    out = tgen.gears["r2"].vtysh_json(
        "show bgp l2vpn evpn route detail type prefix json"
    )
    if out is None or "numPrefix" not in out:
        return NO_TABLE
    entry = out.get(rd)
    route = entry.get(rt5(net)) if isinstance(entry, dict) else None
    if not isinstance(route, dict):
        return None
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


def rt5_gone(tgen, net, rd):
    """A check: r1's RT-5 of net under rd is not in r2's EVPN table, which
    r2 printed."""

    def check():
        got = r2_paths(tgen, net, rd)
        return None if got is None else "RT-5 of %s under %s at r2: %s" % (net, rd, got)

    return check


def rt5_carries(tgen, net, rd, nexthop, rmac):
    """A check: r1's RT-5 of net under rd at r2 has one path, with the next
    hop nexthop and the Router's MAC rmac."""

    def check():
        got = r2_paths(tgen, net, rd)
        if got is None:
            return "no RT-5 of %s under %s at r2" % (net, rd)
        if got == [([nexthop], ["Rmac:" + rmac])]:
            return None
        return "RT-5 of %s under %s at r2: %s, not %s with Rmac:%s" % (
            net,
            rd,
            got,
            nexthop,
            rmac,
        )

    return check


def state_lines(r1):
    return [l.strip() for l in r1.vtysh_cmd("show bgp state-text").splitlines()]


def state_has(r1, line, present=True):
    "A check: bgpd's state text has line (stripped), or not."

    def check():
        has = line in state_lines(r1)
        return None if has == present else "state text, %r: %s" % (line, has)

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backend(r1, present=True):
    "A check: bgpd is a backend of mgmtd, or not."

    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        if ("bgpd" in out) == present:
            return None
        return "bgpd a backend of mgmtd: %s, wanted %s: %s" % (
            "bgpd" in out,
            present,
            out,
        )

    return check


def put(r1, tree):
    "The services tree becomes tree, beside the BGP of l3vpn default."
    edit_ok(r1, "replace", ROOT, with_base(tree, BASE))


#
# the tests
#


def test_base_instance_and_tenants(tgen):
    "RED and BLUE with advertise-primary-ip unset: both subnets at r2."
    r1 = tgen.gears["r1"]
    expect(backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    put(r1, services())
    expect(lambda: check_session(tgen), "no session", count=90)
    for net, rd in ((RED_NET, RED_RD), (BLUE_NET, BLUE_RD)):

        def present(net=net, rd=rd):
            out = tgen.gears["r2"].vtysh_cmd(
                "show bgp l2vpn evpn route type prefix json", isjson=True
            )
            entry = out.get(rd)
            if isinstance(entry, dict) and rt5(net) in entry:
                return None
            return "no RT-5 of %s under %s at r2" % (net, rd)

        expect(present, "the subnet at r2", count=90)


def test_anycast_mac_of_each_tenant(tgen):
    """bgpd holds each L3VNI with its tunnel source, its anycast MAC as
    Router's MAC and advertise-pip on: the setting acts in this topology."""
    r1 = tgen.gears["r1"]
    for vni, vtep, vrr in ((4001, RED_VTEP, RED_VRR), (4002, BLUE_VTEP, BLUE_VRR)):
        want = {"advertisePip": "Enabled", "originatorIp": vtep, "rmac": vrr}

        def check(vni=vni, want=want):
            out = r1.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)
            return topotest.json_cmp(out, want)

        expect(check, "L3VNI %d at r1" % vni)


def test_ipv4_primary_ip_unset_set_disable(tgen):
    """RED (IPv4 tunnel source): unset, the router ID and the SVI's MAC at
    r2; advertise enable, the same; an address and a MAC, both; an address
    alone, the address and the SVI's MAC; advertise disable, the tunnel
    source and the anycast MAC; unset again, the router ID and the SVI's
    MAC."""
    r1 = tgen.gears["r1"]
    mac = svi_mac(r1, 4001)
    steps = (
        (None, ROUTER_ID, mac, None),
        ({"advertise": "enable"}, ROUTER_ID, mac, None),
        (
            {"address": "10.0.0.11", "mac": "02:00:00:00:00:11"},
            "10.0.0.11",
            "02:00:00:00:00:11",
            "advertise-pip ip 10.0.0.11 mac 02:00:00:00:00:11",
        ),
        ({"address": "10.0.0.12"}, "10.0.0.12", mac, "advertise-pip ip 10.0.0.12"),
        ({"advertise": "disable"}, RED_VTEP, RED_VRR, "no advertise-pip"),
        (None, ROUTER_ID, mac, None),
    )
    for pip, nexthop, rmac, line in steps:
        put(r1, services(red_pip=pip))
        what = "RED with advertise-primary-ip %s" % pip
        expect(rt5_carries(tgen, RED_NET, RED_RD, nexthop, rmac), what)
        if line:
            expect(state_has(r1, line), what)
    for line in (
        "advertise-pip ip 10.0.0.12",
        "no advertise-pip",
        "advertise-pip ip 10.0.0.11 mac 02:00:00:00:00:11",
    ):
        expect(state_has(r1, line, False), "unset: bgpd holds %r" % line)
    expect(
        rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_VTEP, BLUE_VRR),
        "BLUE moved with RED's setting",
    )


def lo_address(r1, add):
    "BLUE_PRIMARY added to r1's lo, or removed."
    if add:
        r1.cmd_raises("ip -6 addr add %s/128 dev lo nodad" % BLUE_PRIMARY)
    else:
        r1.cmd_raises("ip -6 addr del %s/128 dev lo" % BLUE_PRIMARY)


def test_ipv6_primary_ip_arrives_late(tgen):
    """BLUE (IPv6 tunnel source) came up while lo had no global IPv6
    address but its tunnel source: no primary address, so the tunnel
    source and the anycast MAC at r2. The address added to lo: it and the
    SVI's MAC; removed: the tunnel source and the anycast MAC; added again:
    the address. advertise disable: the tunnel source; the address removed
    and the setting unset: still the tunnel source; the address added: it
    again. RED does not move."""
    r1 = tgen.gears["r1"]
    mac = svi_mac(r1, 4002)
    red_mac = svi_mac(r1, 4001)

    def blue(nexthop, rmac, what):
        expect(rt5_carries(tgen, BLUE_NET, BLUE_RD, nexthop, rmac), what)

    blue(BLUE_VTEP, BLUE_VRR, "before the address")
    lo_address(r1, True)
    blue(BLUE_PRIMARY, mac, "the address added")
    lo_address(r1, False)
    blue(BLUE_VTEP, BLUE_VRR, "the address removed")
    lo_address(r1, True)
    blue(BLUE_PRIMARY, mac, "the address added again")

    put(r1, services(blue_pip={"advertise": "disable"}))
    blue(BLUE_VTEP, BLUE_VRR, "advertise disable")
    expect(state_has(r1, "no advertise-pip"), "BLUE's advertise disable")
    lo_address(r1, False)
    put(r1, services())
    expect(state_has(r1, "no advertise-pip", False), "BLUE's advertise unset")
    blue(BLUE_VTEP, BLUE_VRR, "unset without the address")
    lo_address(r1, True)
    blue(BLUE_PRIMARY, mac, "the address added after the unset")
    expect(rt5_carries(tgen, RED_NET, RED_RD, ROUTER_ID, red_mac), "RED moved")
    lo_address(r1, False)
    blue(BLUE_VTEP, BLUE_VRR, "the address removed at the end")


#
# the configured address of either family
#


def vni_json(r1, vni):
    return r1.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)


def reason(vtep):
    "Why an address of the other family than vtep is not applied (bgpd/bgp_evpn.c)."
    return "the tunnel source %s is an %s address" % (
        vtep,
        "IPv6" if ":" in vtep else "IPv4",
    )


def pip_state(r1, vni, configured, not_applied=None):
    """A check: bgpd shows the configured primary address of the L3VNI vni
    as configured (None: none) and as not applied with the reason
    not_applied (None: applied, then it is the primary address in use)."""

    def check():
        out = vni_json(r1, vni)
        want = {"sysIPConfigured": configured, "sysIPNotApplied": not_applied}
        if configured and not not_applied:
            want["sysIP"] = configured
        got = {key: out.get(key) for key in want}
        return None if got == want else "L3VNI %d at r1: %s, not %s" % (vni, got, want)

    return check


def log_length(r1):
    "The length of r1's bgpd log, to read what comes after."
    return len(r1.run("cat %s/bgpd.log" % r1.gearlogdir))


def not_applied_line(vrf, vni, address, vtep):
    "The line bgpd logs when address is not applied in vrf (bgpd/bgp_evpn.c)."
    return "VRF %s L3VNI %d: advertise-pip ip %s is not applied: %s" % (
        vrf,
        vni,
        address,
        reason(vtep),
    )


def logged(r1, at, line, count):
    "A check: r1's bgpd log from the length at on has line count times."

    def check():
        text = r1.run("cat %s/bgpd.log" % r1.gearlogdir)[at:]
        got = sum(1 for each in text.splitlines() if line in each)
        return (
            None if got == count else "%r logged %d times, not %d" % (line, got, count)
        )

    return check


def vxlan_back(tgen, local):
    """BLUE's VXLAN device vxlan4002 made again with the tunnel source
    local: bgpd holds the L3VNI with it and with the anycast MAC of
    br4002-v0 as Router's MAC again (the bridge br4002 loses its carrier
    with its only port and comes up after the VXLAN device), so the
    setting acts."""
    r1 = tgen.gears["r1"]
    add_vxlan(r1, 4002, local)
    want = {"originatorIp": local, "rmac": BLUE_VRR}
    expect(
        lambda: topotest.json_cmp(vni_json(r1, 4002), want),
        "L3VNI 4002 back with its anycast MAC",
    )


def vxlan_again(tgen, local):
    """BLUE's VXLAN device vxlan4002 removed (its L3VNI gone, BLUE's RT-5
    gone at r2) and made again with the tunnel source local (None: not
    made again)."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del vxlan4002")
    expect(rt5_gone(tgen, BLUE_NET, BLUE_RD), "BLUE's L3VNI gone")
    if local:
        vxlan_back(tgen, local)


BLUE_ADDR = "2001:db8:2::21"
BLUE_ADDR2 = "2001:db8:2::22"
BLUE_MAC = "02:00:00:00:00:21"


def test_ipv6_primary_ip_set_change_disable_unset(tgen):
    """BLUE (IPv6 tunnel source), live: an IPv6 address and a MAC, both at
    r2 and in r1's state; an IPv6 address alone, it and the SVI's MAC;
    advertise disable, the tunnel source and the anycast MAC, no address
    configured; unset, the tunnel source and the anycast MAC (lo has no
    other global IPv6 address). RED does not move."""
    r1 = tgen.gears["r1"]
    mac = svi_mac(r1, 4002)
    steps = (
        (
            {"address": BLUE_ADDR, "mac": BLUE_MAC},
            BLUE_ADDR,
            BLUE_MAC,
            "advertise-pip ip %s mac %s" % (BLUE_ADDR, BLUE_MAC),
        ),
        ({"address": BLUE_ADDR2}, BLUE_ADDR2, mac, "advertise-pip ip %s" % BLUE_ADDR2),
        ({"advertise": "disable"}, BLUE_VTEP, BLUE_VRR, "no advertise-pip"),
        (None, BLUE_VTEP, BLUE_VRR, None),
    )
    for pip, nexthop, rmac, line in steps:
        put(r1, services(blue_pip=pip))
        what = "BLUE with advertise-primary-ip %s" % pip
        expect(rt5_carries(tgen, BLUE_NET, BLUE_RD, nexthop, rmac), what)
        address = pip.get("address") if pip else None
        expect(pip_state(r1, 4002, address), what)
        if line:
            expect(state_has(r1, line), what)
    expect(
        state_has(r1, "advertise-pip ip %s" % BLUE_ADDR2, False), "unset: bgpd holds it"
    )
    expect(
        rt5_carries(tgen, RED_NET, RED_RD, ROUTER_ID, svi_mac(r1, 4001)),
        "RED moved with BLUE's setting",
    )


# an address of the other family than the tenant's tunnel source
RED_OTHER = "2001:db8:2::31"
BLUE_OTHER = "10.0.0.13"


def test_primary_ip_of_the_other_family(tgen):
    """An IPv6 address at RED and an IPv4 address at BLUE, each after an
    address of its own family that applied: r2 sees what it sees with the
    leaf unset, r1 shows each address as not applied with the reason, the
    log has the line of each once. A global IPv6 address of lo moves BLUE
    as with the leaf unset, without a second line. Then BLUE's VXLAN device
    is made again with an IPv4 tunnel source: BLUE's address applies,
    without an edit; again with the IPv6 one: not applied, logged again."""
    r1 = tgen.gears["r1"]
    red_mac = svi_mac(r1, 4001)
    put(r1, services(red_pip={"address": "10.0.0.12"}, blue_pip={"address": BLUE_ADDR}))
    expect(rt5_carries(tgen, RED_NET, RED_RD, "10.0.0.12", red_mac), "RED's own")
    expect(
        rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_ADDR, svi_mac(r1, 4002)), "BLUE's own"
    )

    at = log_length(r1)
    put(r1, services(red_pip={"address": RED_OTHER}, blue_pip={"address": BLUE_OTHER}))
    expect(rt5_carries(tgen, RED_NET, RED_RD, ROUTER_ID, red_mac), "RED as unset")
    expect(rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_VTEP, BLUE_VRR), "BLUE as unset")
    expect(pip_state(r1, 4001, RED_OTHER, reason(RED_VTEP)), "RED not applied")
    expect(pip_state(r1, 4002, BLUE_OTHER, reason(BLUE_VTEP)), "BLUE not applied")
    red_line = not_applied_line("RED", 4001, RED_OTHER, RED_VTEP)
    blue_line = not_applied_line("BLUE", 4002, BLUE_OTHER, BLUE_VTEP)
    expect(logged(r1, at, red_line, 1), "RED's line")
    expect(logged(r1, at, blue_line, 1), "BLUE's line")
    expect(state_has(r1, "advertise-pip ip %s" % BLUE_OTHER), "BLUE's address held")

    # BLUE derives its address as unset; the routes go out again, no line
    lo_address(r1, True)
    expect(
        rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_PRIMARY, svi_mac(r1, 4002)),
        "BLUE as unset with lo's address",
    )
    lo_address(r1, False)
    expect(rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_VTEP, BLUE_VRR), "lo's gone")
    expect(logged(r1, at, blue_line, 1), "BLUE's line once")
    expect(logged(r1, at, red_line, 1), "RED's line once")

    # the tunnel source of BLUE becomes IPv4 (RED's): the address applies
    vxlan_again(tgen, RED_VTEP)
    expect(pip_state(r1, 4002, BLUE_OTHER), "BLUE with an IPv4 tunnel source")
    expect(
        rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_OTHER, svi_mac(r1, 4002)),
        "BLUE's address applied",
    )
    # and IPv6 again: not applied, said again
    vxlan_again(tgen, BLUE_VTEP)
    expect(pip_state(r1, 4002, BLUE_OTHER, reason(BLUE_VTEP)), "BLUE IPv6 again")
    expect(
        rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_VTEP, BLUE_VRR), "BLUE as unset again"
    )
    expect(logged(r1, at, blue_line, 2), "BLUE's line once per change")
    expect(rt5_carries(tgen, RED_NET, RED_RD, ROUTER_ID, red_mac), "RED moved")


def test_primary_ip_before_the_l3vni(tgen):
    """An address configured while BLUE has no L3VNI (its VXLAN device
    gone), then the L3VNI comes: an IPv6 address applies; an IPv4 one is
    not applied, shown so and logged once."""
    r1 = tgen.gears["r1"]
    other = "10.0.0.14"
    vxlan_again(tgen, None)
    put(r1, services(red_pip={"address": RED_OTHER}, blue_pip={"address": BLUE_ADDR}))
    vxlan_back(tgen, BLUE_VTEP)
    expect(pip_state(r1, 4002, BLUE_ADDR), "the IPv6 address configured before")
    expect(
        rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_ADDR, svi_mac(r1, 4002)),
        "BLUE's address configured before its L3VNI",
    )

    vxlan_again(tgen, None)
    at = log_length(r1)
    put(r1, services(red_pip={"address": RED_OTHER}, blue_pip={"address": other}))
    vxlan_back(tgen, BLUE_VTEP)
    expect(pip_state(r1, 4002, other, reason(BLUE_VTEP)), "the IPv4 address before")
    expect(
        rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_VTEP, BLUE_VRR),
        "BLUE as unset, the IPv4 address configured before its L3VNI",
    )
    expect(
        logged(r1, at, not_applied_line("BLUE", 4002, other, BLUE_VTEP), 1),
        "BLUE's line",
    )


def pip_view(tgen):
    """What a cold start must give again: the primary address of each
    L3VNI as r1 shows it and r1's RT-5 at r2."""
    r1 = tgen.gears["r1"]
    view = {}
    for vni in (4001, 4002):
        out = vni_json(r1, vni)
        view[vni] = {
            key: out.get(key)
            for key in (
                "advertisePip",
                "sysIP",
                "sysMac",
                "sysIPConfigured",
                "sysIPNotApplied",
            )
        }
    view["red"] = r2_paths(tgen, RED_NET, RED_RD)
    view["blue"] = r2_paths(tgen, BLUE_NET, BLUE_RD)
    return view


def test_bgpd_cold_start(tgen):
    """An IPv6 address and a MAC at BLUE, an IPv6 address at RED (not
    applied); bgpd restarted takes mgmtd's running tree: the same in r1's
    state and at r2, RED's line logged once."""
    r1 = tgen.gears["r1"]
    put(
        r1,
        services(
            red_pip={"address": RED_OTHER},
            blue_pip={"address": BLUE_ADDR, "mac": BLUE_MAC},
        ),
    )
    expect(rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_ADDR, BLUE_MAC), "BLUE live")
    expect(pip_state(r1, 4001, RED_OTHER, reason(RED_VTEP)), "RED live")
    expect(rt5_carries(tgen, RED_NET, RED_RD, ROUTER_ID, svi_mac(r1, 4001)), "RED live")
    before = pip_view(tgen)
    at = log_length(r1)
    r1.net.killRouterDaemons(["bgpd"])
    expect(backend(r1, False), "bgpd did not stop")
    r1.net.startRouterDaemons(["bgpd"])
    expect(backend(r1), "bgpd did not come back", count=90)
    expect(lambda: check_session(tgen), "no session after the restart", count=90)

    def same():
        now = pip_view(tgen)
        return None if now == before else "after: %s, before: %s" % (now, before)

    expect(same, "the cold start differs", count=90)
    expect(
        logged(r1, at, not_applied_line("RED", 4001, RED_OTHER, RED_VTEP), 1),
        "RED's line after the restart",
    )


def test_primary_ip_refused(tgen):
    """An unspecified, limited broadcast, loopback, multicast or link-local
    address of either family is refused at the commit, with every daemon
    running: running, candidate and the routes at r2 stay."""
    r1 = tgen.gears["r1"]
    tree = services(
        red_pip={"address": RED_OTHER},
        blue_pip={"address": BLUE_ADDR, "mac": BLUE_MAC},
    )
    put(r1, tree)
    red_mac = svi_mac(r1, 4001)
    expect(rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_ADDR, BLUE_MAC), "BLUE")
    expect(rt5_carries(tgen, RED_NET, RED_RD, ROUTER_ID, red_mac), "RED")

    def unchanged():
        for check in (
            rt5_carries(tgen, BLUE_NET, BLUE_RD, BLUE_ADDR, BLUE_MAC),
            rt5_carries(tgen, RED_NET, RED_RD, ROUTER_ID, red_mac),
            pip_state(r1, 4001, RED_OTHER, reason(RED_VTEP)),
            pip_state(r1, 4002, BLUE_ADDR),
        ):
            result = check()
            assert result is None, result

    # each family at each tenant: of its tunnel source's and of the other
    cases = [
        ("RED", address)
        for address in ("0.0.0.0", "255.255.255.255", "127.0.0.1", "::", "::1")
    ]
    cases += [
        ("BLUE", address)
        for address in ("224.0.0.5", "169.254.1.1", "ff02::5", "fe80::1")
    ]
    for name, address in cases:
        pips = {
            "red_pip": {"address": RED_OTHER},
            "blue_pip": {"address": BLUE_ADDR, "mac": BLUE_MAC},
        }
        pips["%s_pip" % name.lower()] = {"address": address}
        path = ROOT + "/l3vpn[name='%s']/domain[name='dc']" % name
        edit_refused(
            r1,
            "replace",
            ROOT,
            with_base(services(**pips), BASE),
            "%s/evpn/advertise-primary-ip/address: %s" % (path, PIP_ADDRESS),
            ROOT,
            unchanged,
        )


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
