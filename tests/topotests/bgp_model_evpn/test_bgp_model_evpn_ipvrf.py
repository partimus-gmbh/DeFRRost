#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The IP-VRFs of a model bgpd (r1: zebra, mgmtd, bgpd --model) from the
tree: the L3VNI of a tenant and its IP prefix routes (RT-5).

r2 is a VTEP with the L3VNIs 4001 (VRF RED) and 4002 (VRF BLUE),
the observer: r1's RT-5 routes are read in r2's EVPN table by RD, and in
r2's VRF tables where r2 imports them. r1 has the VRFs RED (L3VNI device
vxlan4001, SVI br4001, the connected subnet 10.10.1.0/24 on red1) and BLUE
(vxlan4002, br4002, 10.10.2.0/24 on blue1), and the bridge domain br100 in
RED with the subnet 10.10.100.0/24.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_apply_order import deliver
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, DC, ipvrf_tenant, join, merge_base, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
RED_NET = "10.10.1.0"
BLUE_NET = "10.10.2.0"
EXTRA_NET = "10.10.9.0/24"
BD_NET = "10.10.100.0"

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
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


def advertise(extra=None):
    "ip-prefix-routes with IPv4 advertise enable and the leaves of extra."
    family = {"advertise": "enable"}
    family.update(extra or {})
    return {"ip-prefix-routes": {"ipv4": family}}


def tenant(name, l3vni=None, evpn=None, bgp=None, vpls=None):
    """The tenant name on the VRF name: its IP-VRF in dc with l3vni and the
    leaves of evpn, its BGP container bgp, its bridge domains vpls."""
    return ipvrf_tenant(name, l3vni, evpn if l3vni else None, bgp, vpls)


def services(*tenants):
    "The domain dc and tenants."
    return join({MODULE: {"domain": [DC]}}, *tenants)


def red(evpn=None, bgp=REDISTRIBUTE, l3vni=4001, vpls=None):
    return tenant("RED", l3vni, evpn if evpn is not None else advertise(), bgp, vpls)


def blue(evpn=None, bgp=REDISTRIBUTE, l3vni=4002):
    return tenant("BLUE", l3vni, evpn if evpn is not None else advertise(), bgp)


def add_l3vni(router, vni, vrf):
    "The L3VNI vni of vrf: VXLAN device vxlan<vni> in the bridge br<vni>, the SVI."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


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
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        add_vrf(router, "RED", 10)
        add_vrf(router, "BLUE", 20)
        add_l3vni(router, 4001, "RED")
        add_l3vni(router, 4002, "BLUE")
    r1 = tgen.gears["r1"]
    add_subnet(r1, "red1", "RED", "10.10.1.1/24")
    add_subnet(r1, "blue1", "BLUE", "10.10.2.1/24")
    r1.cmd_raises("ip link add br100 type bridge")
    r1.cmd_raises("ip link set br100 master RED")
    r1.cmd_raises(
        "ip link add vxlan100 type vxlan id 100 dstport 4789 local %s nolearning"
        % LO["r1"]
    )
    r1.cmd_raises("ip link set vxlan100 master br100 addrgenmode none")
    r1.cmd_raises("ip addr add 10.10.100.1/24 dev br100")
    r1.cmd_raises("ip link set br100 up")
    r1.cmd_raises("ip link set vxlan100 up")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf/r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf/r2/frr.conf"), extra_daemons=[("bgpd", "--model")]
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


def rt5_of_r1(tgen, net):
    """The RDs under which r2's EVPN table has an RT-5 of net that is not
    r2's own (r2's RDs are 10.0.0.2:N), sorted."""
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type prefix json", isjson=True
    )
    rds = []
    for rd, entry in out.items():
        if not isinstance(entry, dict) or rd.startswith(LO["r2"] + ":"):
            continue
        if any(p.startswith("[5]") and "[%s]" % net in p for p in entry):
            rds.append(rd)
    return sorted(rds)


def rt5_rds(tgen, net, want):
    "A check: r1's RT-5 of net is at r2 under exactly the RDs want."

    def check():
        got = rt5_of_r1(tgen, net)
        return None if got == sorted(want) else "RT-5 of %s under %s" % (net, got)

    return check


def rt5_origin(tgen, net, rd, want):
    """A check: r1's RT-5 of net under rd at r2 has the origin want. bgpd
    originates zebra's subnet prefixes with origin IGP, a redistributed
    route keeps the origin of its source (connected: incomplete)."""

    def check():
        out = tgen.gears["r2"].vtysh_cmd(
            "show bgp l2vpn evpn route type prefix json", isjson=True
        )
        entry = out.get(rd)
        origins = []
        if isinstance(entry, dict):
            for p, route in entry.items():
                if p.startswith("[5]") and "[%s]" % net in p:
                    origins = [
                        path.get("origin") for paths in route["paths"] for path in paths
                    ]
        if origins == [want]:
            return None
        return "RT-5 of %s under %s: origins %s" % (net, rd, origins)

    return check


def r2_vrf_has(tgen, vrf, prefix, present=True):
    "A check: r2's BGP table of vrf has prefix (imported from EVPN), or not."

    def check():
        out = tgen.gears["r2"].vtysh_cmd(
            "show bgp vrf %s ipv4 unicast json" % vrf, isjson=True
        )
        has = prefix in out.get("routes", {})
        return None if has == present else "r2 VRF %s: %s %s" % (vrf, prefix, has)

    return check


def state_lines(r1):
    return [l.strip() for l in r1.vtysh_cmd("show bgp state-text").splitlines()]


def state_has(r1, line, present=True):
    "A check: bgpd's state text has line (stripped), or not."

    def check():
        has = line in state_lines(r1)
        return None if has == present else "state text, %r: %s" % (line, has)

    return check


def vrf_l3vni(r1, vrf, want):
    "A check: bgpd runs the instance of vrf with the L3VNI want (None: no instance)."

    def check():
        out = r1.vtysh_cmd("show bgp vrfs %s json" % vrf, isjson=True)
        got = out.get(vrf, {}).get("l3vni") if out.get(vrf) else None
        return None if got == want else "instance of %s: l3vni %s" % (vrf, got)

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def put(r1, tree):
    "The services tree becomes tree, beside the BGP of vrf default."
    edits_ok(r1, with_base(tree, BASE))


#
# the tests
#


def test_base_instance_and_session(tgen):
    r1 = tgen.gears["r1"]
    expect(lambda: check_backend(r1), "bgpd is no backend")
    merge_base(r1, BASE)
    expect(lambda: check_session(tgen), "no session")


@pytest.mark.parametrize("order", [("bgpd", "zebra"), ("zebra", "bgpd")])
def test_l3vni_of_a_tenant_without_bgp(tgen, order):
    """RED declares its L3VNI and a default route, nothing else: the model
    makes RED's instance (it shows in bgpd's state text, so it is no
    instance zebra made), zebra binds the L3VNI to it and r2 has the
    default route under RED's auto RD (router-id:L3VNI), either daemon
    applying first. The IP-VRF removed: the route goes, the instance ends."""
    r1 = tgen.gears["r1"]
    tree = services(
        red(
            evpn={"ip-prefix-routes": {"ipv4": {"originate-default-route": "enable"}}},
            bgp=None,
        )
    )
    with deliver(r1, list(order), with_base(tree, BASE)):
        pass
    expect(vrf_l3vni(r1, "RED", 4001), "RED's L3VNI")
    expect(
        state_has(r1, "router bgp 65000 vrf RED"), "RED's instance is not the model's"
    )
    expect(rt5_rds(tgen, "0.0.0.0", ["10.0.0.1:4001"]), "the default route at r2")
    put(r1, services(tenant("RED")))
    expect(rt5_rds(tgen, "0.0.0.0", []), "the default route stays at r2")
    expect(vrf_l3vni(r1, "RED", None), "RED's instance stays")


@pytest.mark.parametrize("order", [("bgpd", "zebra"), ("zebra", "bgpd")])
def test_rt5_of_a_connected_subnet(tgen, order):
    """RED with its BGP (redistribute connected) and advertise enable: r2
    has RED's subnet under 10.0.0.1:4001 and imports it into its RED; the
    L3VNI removed with the BGP staying: gone at r2, the instance stays."""
    r1 = tgen.gears["r1"]
    with deliver(r1, list(order), with_base(services(red()), BASE)):
        pass
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4001"]), "RED's subnet at r2")
    expect(r2_vrf_has(tgen, "RED", RED_NET + "/24"), "r2 does not import it")
    put(r1, services(tenant("RED", bgp=REDISTRIBUTE)))
    expect(rt5_rds(tgen, RED_NET, []), "RED's subnet stays at r2")
    expect(vrf_l3vni(r1, "RED", 0), "RED's instance without its L3VNI")


def test_advertise_on_off_unset(tgen):
    "advertise enable, disable, unset (disable), enable again."
    r1 = tgen.gears["r1"]
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4001"]), "enable")
    put(
        r1, services(red(evpn={"ip-prefix-routes": {"ipv4": {"advertise": "disable"}}}))
    )
    expect(rt5_rds(tgen, RED_NET, []), "disable")
    expect(state_has(r1, "advertise ipv4 unicast", False), "bgpd advertises")
    put(r1, services(red(evpn={})))
    expect(rt5_rds(tgen, RED_NET, []), "unset")
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4001"]), "enable again")
    expect(state_has(r1, "advertise ipv4 unicast"), "bgpd does not advertise")


def test_gateway_ip_and_readvertise(tgen):
    """gateway-ip enable and readvertise-evpn-routes disable with advertise
    on: bgpd holds them, the subnet stays at r2; unset: gone from bgpd."""
    r1 = tgen.gears["r1"]
    put(r1, services(red(evpn=advertise({"gateway-ip": "enable"}))))
    expect(state_has(r1, "advertise ipv4 unicast gateway-ip"), "gateway-ip")
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4001"]), "with gateway-ip")
    put(r1, services(red(evpn=advertise({"readvertise-evpn-routes": "disable"}))))
    expect(state_has(r1, "advertise ipv4 unicast skip-evpn-imported"), "readvertise")
    put(r1, services(red()))
    expect(state_has(r1, "advertise ipv4 unicast"), "both unset")
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4001"]), "both unset at r2")


def test_type5_off_and_a_network_in_one_commit(tgen):
    """advertise disable and a network of RED in one commit: r2 has
    neither; advertise enable again: both."""
    r1 = tgen.gears["r1"]
    # a network without a route of the RIB behind it
    bgp = {
        "network-requires-rib-route": False,
        "address-family": {
            "ipv4-unicast": {
                "redistribute": [{"protocol": "connected"}],
                "network": [{"prefix": EXTRA_NET}],
            }
        },
    }
    off = {"ip-prefix-routes": {"ipv4": {"advertise": "disable"}}}
    put(r1, services(red(evpn=off, bgp=bgp)))
    expect(rt5_rds(tgen, RED_NET, []), "RED's subnet with advertise disable")
    expect(rt5_rds(tgen, "10.10.9.0", []), "the network with advertise disable")
    put(r1, services(red(bgp=bgp)))
    expect(rt5_rds(tgen, "10.10.9.0", ["10.0.0.1:4001"]), "the network")
    put(r1, services(red()))
    expect(rt5_rds(tgen, "10.10.9.0", []), "the network removed")


def test_default_route_on_off_unset(tgen):
    r1 = tgen.gears["r1"]
    on = advertise({"originate-default-route": "enable"})
    put(r1, services(red(evpn=on)))
    expect(rt5_rds(tgen, "0.0.0.0", ["10.0.0.1:4001"]), "enable")
    expect(state_has(r1, "default-originate ipv4"), "bgpd does not originate")
    put(r1, services(red(evpn=advertise({"originate-default-route": "disable"}))))
    expect(rt5_rds(tgen, "0.0.0.0", []), "disable")
    put(r1, services(red(evpn=on)))
    expect(rt5_rds(tgen, "0.0.0.0", ["10.0.0.1:4001"]), "enable again")
    put(r1, services(red()))
    expect(rt5_rds(tgen, "0.0.0.0", []), "unset")
    expect(state_has(r1, "default-originate ipv4", False), "bgpd originates")


def test_rd_configured_index_and_l3vni(tgen):
    """RED's RD: configured (as2), rd auto-index, unset (the L3VNI). Each
    at r2 alone, the old one gone."""
    r1 = tgen.gears["r1"]
    for rd, text in (
        ({"as2": {"administrator": 65000, "assigned-number": 41}}, "65000:41"),
        ({"auto-index": 77}, "10.0.0.1:77"),
    ):
        put(r1, services(red(evpn=dict(advertise(), rd=rd))))
        expect(rt5_rds(tgen, RED_NET, [text]), "RED's subnet under %s" % text)
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4001"]), "back under the L3VNI")


def test_route_targets(tgen):
    """A manual export route target of RED: r2 sees it on RED's subnet and
    no longer imports it (r2's RED imports 65000:4001); removed: the auto
    route target, imported again."""
    r1 = tgen.gears["r1"]
    manual = {"export": {"as2": [{"global-admin": 65000, "local-admin": 999}]}}
    put(r1, services(red(evpn=dict(advertise(), **{"route-target": manual}))))
    expect(r2_vrf_has(tgen, "RED", RED_NET + "/24", False), "r2 imports by the auto RT")
    expect(state_has(r1, "route-target export 65000:999"), "bgpd's export RT")
    put(r1, services(red()))
    expect(r2_vrf_has(tgen, "RED", RED_NET + "/24"), "r2 does not import again")


def test_primary_ip_and_mac(tgen):
    """advertise-primary-ip with an address and a MAC, advertise disable,
    unset: bgpd holds each (r1's Router's MAC is no anycast MAC, so the
    routes at r2 do not change)."""
    r1 = tgen.gears["r1"]
    pip = {"address": "10.0.0.11", "mac": "02:00:00:00:00:11"}
    put(r1, services(red(evpn=dict(advertise(), **{"advertise-primary-ip": pip}))))
    expect(
        state_has(r1, "advertise-pip ip 10.0.0.11 mac 02:00:00:00:00:11"), "the address"
    )
    off = {"advertise": "disable"}
    put(r1, services(red(evpn=dict(advertise(), **{"advertise-primary-ip": off}))))
    expect(
        state_has(r1, "advertise-pip ip 10.0.0.11 mac 02:00:00:00:00:11", False),
        "the address stays",
    )
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4001"]), "RED's subnet")


def test_gateway_ip_resolution_state(tgen):
    "The mode that RED uses and where it comes from: RED, its domain or neither."
    r1 = tgen.gears["r1"]
    red_dc = vrf_xpath("RED", "/frr-services:l3vpn/domain[name='dc']")
    path = "/evpn/ip-prefix-routes/gateway-ip-resolution"
    leaves = {
        "tenant": red_dc + path + "/mode",
        "domain": ROOT + "/domain[name='dc']/evpn/gateway-ip-resolution/mode",
    }

    def _edits(tenant, domain):
        "The edits that set the mode of both, None: unset."
        evpn = {"ip-prefix-routes": {"gateway-ip-resolution": {"mode": tenant}}}
        l3vpn = {"domain": [{"name": "dc", "evpn": evpn}]}
        red_entry = {"name": "RED", "frr-services:l3vpn": l3vpn}
        evpn = {"gateway-ip-resolution": {"mode": domain}}
        services_top = {"domain": [{"name": "dc", "evpn": evpn}]}
        merges = {
            "tenant": ("merge", vrf_xpath("RED"), {"frr-vrf:vrf": [red_entry]}),
            "domain": ("merge", ROOT, {MODULE: services_top}),
        }
        return [
            merges[level] if mode else ("remove", leaves[level], None)
            for level, mode in (("tenant", tenant), ("domain", domain))
        ]

    def _state():
        shown = r1.vtysh_cmd(
            "show mgmt get-data {}{} json".format(red_dc, path), isjson=True
        )
        entry = shown.get("frr-vrf:vrf", [{}])[0].get("frr-services:l3vpn", {})
        routes = entry.get("domain", [{}])[0].get("evpn", {}).get("ip-prefix-routes")
        state = (routes or {}).get("gateway-ip-resolution", {})
        return state.get("oper-mode"), state.get("mode-origin")

    for tenant, domain, wanted in (
        (None, None, ("extended", "default")),
        (None, "strict", ("strict", "domain")),
        ("disabled", "strict", ("disabled", "tenant")),
        ("extended", None, ("extended", "tenant")),
        (None, "disabled", ("disabled", "domain")),
        (None, None, ("extended", "default")),
    ):
        edits_ok(r1, _edits(tenant, domain))
        assert _state() == wanted, "tenant {}, domain {}".format(tenant, domain)


def test_advertise_subnet_of_a_bridge_domain(tgen):
    """bd100 of RED with advertise-subnet-prefix-route enable: r2 has the
    subnet of br100 as RED's RT-5; disable: gone; enable again; RED's RD
    changed and back: the subnet under the new RD alone; unset: gone.
    RED's BGP redistributes nothing here: br100's subnet is a connected
    route of RED, so with redistribute connected it would be at r2 without
    the setting, and zebra's subnet is told from it by its origin (IGP)."""
    r1 = tgen.gears["r1"]
    auto_rd = "10.0.0.1:4001"

    def bd(value):
        evpn = {"vni": 100}
        if value:
            evpn["advertise-subnet-prefix-route"] = value
        return [{"name": "bd100", "domain": [{"name": "dc", "evpn": evpn}]}]

    def red_bd(value, evpn=None):
        return services(red(evpn=evpn, bgp=None, vpls=bd(value)))

    put(r1, red_bd("enable"))
    expect(rt5_rds(tgen, BD_NET, [auto_rd]), "the subnet at r2")
    expect(rt5_origin(tgen, BD_NET, auto_rd, "IGP"), "the subnet is not zebra's")
    expect(rt5_rds(tgen, RED_NET, []), "RED's redistributed subnet stays")
    put(r1, red_bd("disable"))
    expect(rt5_rds(tgen, BD_NET, []), "the subnet stays at r2")
    put(r1, red_bd("enable"))
    expect(rt5_rds(tgen, BD_NET, [auto_rd]), "the subnet again")
    rd = {"rd": {"as2": {"administrator": 65000, "assigned-number": 41}}}
    put(r1, red_bd("enable", evpn=dict(advertise(), **rd)))
    expect(rt5_rds(tgen, BD_NET, ["65000:41"]), "the subnet under the new RD")
    put(r1, red_bd("enable"))
    expect(rt5_rds(tgen, BD_NET, [auto_rd]), "the subnet back under the auto RD")
    expect(rt5_origin(tgen, BD_NET, auto_rd, "IGP"), "the subnet is not zebra's")
    put(r1, red_bd(None))
    expect(rt5_rds(tgen, BD_NET, []), "unset")


def rt5_rds_strict(router, net):
    """The RDs under which router's EVPN table has an RT-5 of net that is
    not r2's own, sorted; None where bgpd gave no JSON answer."""
    out = router.vtysh_json("show bgp l2vpn evpn route type prefix json")
    if out is None:
        return None
    rds = []
    for rd, entry in out.items():
        if not isinstance(entry, dict) or rd.startswith(LO["r2"] + ":"):
            continue
        if any(p.startswith("[5]") and "[%s]" % net in p for p in entry):
            rds.append(rd)
    return sorted(rds)


def rt5_at(router, net, want):
    "A check: router's EVPN table has r1's RT-5 of net under exactly the RDs want."

    def check():
        got = rt5_rds_strict(router, net)
        if got is None:
            return "%s gave no answer" % router.name
        if got == sorted(want):
            return None
        return "%s: RT-5 of %s under %s" % (router.name, net, got)

    return check


def bd100_not_live(r1, reason):
    "A check: r1's zebra has ended the VNI 100 for reason, and bgpd has it no more."

    def check():
        zebra = r1.vtysh_json("show evpn vni 100 json")
        bgp = r1.vtysh_json("show bgp l2vpn evpn vni 100 json")
        want = {
            "inKernel": "False",
            "modelReason": "not published",
            "modelReasonDetail": "zebra has not added it, see show evpn vni 100",
        }
        return topotest.json_cmp(
            zebra, {"state": "Down", "downReason": reason}
        ) or topotest.json_cmp(bgp, want)

    return check


def bd100_reason(r1, reason):
    "A check: bgpd's bridge domain of VNI 100 has the model reason reason."

    def check():
        out = r1.vtysh_json("show bgp l2vpn evpn vni 100 json")
        if out is None:
            return "bgpd gave no answer"
        got = out.get("modelReason")
        return None if got == reason else "bd100: %s" % got

    return check


def test_bridge_domain_svi_in_another_tenant(tgen):
    """bd100 of RED advertises its subnet, BLUE is a live IP-VRF that
    exports nothing of its own. br100, bd100's SVI, moves to BLUE: zebra
    ends the VNI (vrf-mismatch) and the subnet is neither at r1 nor at r2,
    under no RD (BLUE's RD above all). Back in RED: under RED's RD again."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    red_rd = "10.0.0.1:4001"
    vpls = [
        {
            "name": "bd100",
            "domain": [
                {
                    "name": "dc",
                    "evpn": {"vni": 100, "advertise-subnet-prefix-route": "enable"},
                }
            ],
        }
    ]
    put(r1, services(red(bgp=None, vpls=vpls), blue(bgp=None)))
    expect(vrf_l3vni(r1, "BLUE", 4002), "BLUE's L3VNI")
    expect(bd100_reason(r1, "none"), "bd100 live")
    expect(rt5_at(r2, BD_NET, [red_rd]), "the subnet under RED's RD at r2")
    try:
        r1.cmd_raises("ip link set br100 master BLUE")
        r1.cmd_raises("ip addr replace 10.10.100.1/24 dev br100")
        expect(bd100_not_live(r1, "vrf-mismatch"), "bd100 in the wrong VRF")
        # zebra ends a subnet ahead of the VNI: bgpd has it by now
        assert rt5_at(r1, BD_NET, [])() is None, rt5_at(r1, BD_NET, [])()
        expect(rt5_at(r2, BD_NET, []), "the subnet gone at r2")
        assert rt5_at(r1, BD_NET, [])() is None, rt5_at(r1, BD_NET, [])()
    finally:
        r1.cmd_raises("ip link set br100 master RED")
        r1.cmd_raises("ip addr replace 10.10.100.1/24 dev br100")
    expect(bd100_reason(r1, "none"), "bd100 live again")
    expect(rt5_at(r2, BD_NET, [red_rd]), "the subnet under RED's RD again")


def test_vrf_device_deleted_and_made_again(tgen):
    """RED's VRF device deleted: r2 loses RED's subnet; made again (a new
    VRF id) with its devices: zebra binds the L3VNI again, r2 has it."""
    r1 = tgen.gears["r1"]
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4001"]), "RED's subnet")
    r1.cmd_raises("ip link del RED")
    expect(rt5_rds(tgen, RED_NET, []), "RED's subnet stays without the VRF")
    add_vrf(r1, "RED", 10)
    r1.cmd_raises("ip link set br4001 master RED")
    r1.cmd_raises("ip link set br100 master RED")
    r1.cmd_raises("ip link set red1 master RED")
    r1.cmd_raises("ip addr replace 10.10.1.1/24 dev red1")
    r1.cmd_raises("ip addr replace 10.10.100.1/24 dev br100")
    expect(vrf_l3vni(r1, "RED", 4001), "RED's L3VNI back")
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4001"]), "RED's subnet back")


def rds_of(rd41, rd42):
    "RED's and BLUE's configured RDs."
    return (
        {"rd": {"as2": {"administrator": 65000, "assigned-number": rd41}}},
        {"rd": {"as2": {"administrator": 65000, "assigned-number": rd42}}},
    )


def test_rd_swap(tgen):
    """RED and BLUE live with configured RDs, then the RDs swapped in one
    commit: each subnet at r2 under the other RD alone."""
    r1 = tgen.gears["r1"]
    rr, rb = rds_of(41, 42)
    put(
        r1,
        services(red(evpn=dict(advertise(), **rr)), blue(evpn=dict(advertise(), **rb))),
    )
    expect(rt5_rds(tgen, RED_NET, ["65000:41"]), "RED under 65000:41")
    expect(rt5_rds(tgen, BLUE_NET, ["65000:42"]), "BLUE under 65000:42")
    rr, rb = rds_of(42, 41)
    put(
        r1,
        services(red(evpn=dict(advertise(), **rr)), blue(evpn=dict(advertise(), **rb))),
    )
    expect(rt5_rds(tgen, RED_NET, ["65000:42"]), "RED under 65000:42")
    expect(rt5_rds(tgen, BLUE_NET, ["65000:41"]), "BLUE under 65000:41")


@pytest.mark.parametrize("order", [("bgpd", "zebra"), ("zebra", "bgpd")])
def test_l3vni_swap(tgen, order):
    """RED and BLUE exchange their L3VNIs, the devices of r1 with them,
    either daemon applying first: r2 imports RED's subnet into the VRF of
    RED's new L3VNI and BLUE's into the other. The second run swaps back."""
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd("show bgp vrfs RED json", isjson=True)
    red_l3vni = 4002 if out.get("RED", {}).get("l3vni") == 4001 else 4001
    blue_l3vni = 4001 if red_l3vni == 4002 else 4002
    r1.cmd_raises("ip link set br%d master RED" % red_l3vni)
    r1.cmd_raises("ip link set br%d master BLUE" % blue_l3vni)
    tree = services(
        red(l3vni=red_l3vni, evpn=advertise()), blue(l3vni=blue_l3vni, evpn=advertise())
    )
    with deliver(r1, list(order), with_base(tree, BASE)):
        pass
    r2_red = "RED" if red_l3vni == 4001 else "BLUE"
    r2_blue = "BLUE" if r2_red == "RED" else "RED"
    expect(vrf_l3vni(r1, "RED", red_l3vni), "RED's new L3VNI")
    expect(vrf_l3vni(r1, "BLUE", blue_l3vni), "BLUE's new L3VNI")
    expect(r2_vrf_has(tgen, r2_red, RED_NET + "/24"), "RED's subnet at r2")
    expect(r2_vrf_has(tgen, r2_blue, RED_NET + "/24", False), "RED's subnet stays")
    expect(r2_vrf_has(tgen, r2_blue, BLUE_NET + "/24"), "BLUE's subnet at r2")
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:%d" % red_l3vni]), "RED's auto RD")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
