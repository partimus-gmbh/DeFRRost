#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An IP-VRF of a model bgpd (r1: zebra, mgmtd, bgpd --model) whose L3VNI
goes and comes back, and the route targets and routes it keeps meanwhile:

- a format of an automatic route target that is not in effect (manual
  route targets in both directions) moves no route: r2 receives nothing
  and r1's imported path stays as it was;
- a local IP prefix route advertised again unchanged keeps no node of
  bgpd's EVPN table: the counts of `show memory json` come back once the
  routes are withdrawn;
- the L3VNI gone (its VXLAN device deleted): h1's MAC/IP route of bd100
  and the route of bd100's own address (the IRB's unique set on br100)
  go out again without the L3VNI's label, Router's MAC and route target,
  the latter with the tunnel source as its next hop instead of RED's
  primary address. Back: with them;
- the tunnel IP holds one reference per live VNI (`show bgp martian
  next-hop`), the L3VNI's going away with it and coming back with it;
- zebra restarted while the VXLAN device of the L3VNI is gone, then an
  edit of the IP-VRF: bgpd publishes no route of it, and holds no L3VNI.

r1 has the VRFs RED (L3VNI 4001: vxlan4001 in br4001, the anycast MAC
00:00:5e:00:01:01 on the macvlan br4001-v0, the subnet 10.10.1.0/24 on
red1, the bridge domain bd100 with br100 and h1 behind hostbond1) and MARK (L3VNI 4009), the marker: its default route
announced, seen at r2, withdrawn and seen gone, so everything r1 sent
before is at r2 (one session, in order). r2 is a VTEP with RED
(L3VNI 4001), which redistributes its connected subnet 10.20.1.0/24 (red2)
into EVPN, and logs every EVPN NLRI it receives from r1.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys
import re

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
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
H1 = "10.10.100.10"
RED_NET = "10.10.1.0"
R2_NET = "10.20.1.0/24"
RED_AUTO = "10.0.0.1:4001"
# RED's anycast MAC (the macvlan on br4001) and the primary address a test gives it
RED_VRR_MAC = "00:00:5e:00:01:01"
RED_PIP = "10.0.0.11"
BD_SVI_IP = "10.10.100.1"
BD_RD = "10.0.0.1:100"
MARK_L3VNI = 4009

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


def rt5(net, plen=24):
    "The key of the RT-5 of net (prefixevpn_prefix2str(), lib/prefix.c)."
    return "[5]:[0]:[%d]:[%s]" % (plen, net)


def advertise(extra=None):
    "ip-prefix-routes with IPv4 advertise and the leaves of extra."
    family = {"advertise": "enable"}
    family.update(extra or {})
    return {"ip-prefix-routes": {"ipv4": family}}


def tenant(name, l3vni, evpn=None, bgp=None, vpls=None):
    ipvrf = {"l3vni": l3vni}
    ipvrf.update(evpn or {})
    entry = {"name": name, "domain": [{"name": "dc", "evpn": ipvrf}]}
    if bgp:
        entry["frr-bgp:bgp"] = bgp
    if vpls:
        entry["vpls"] = vpls
    return entry


def bd100(irb=None):
    "bd100 with the IRB irb (None: none)."
    entry = {"name": "bd100", "domain": [{"name": "dc", "evpn": {"vni": 100}}]}
    if irb:
        entry["irb"] = irb
    return [entry]


def mark(on):
    "The tenant MARK, its default route on or off."
    value = "enable" if on else "disable"
    return tenant(
        "MARK",
        MARK_L3VNI,
        {"ip-prefix-routes": {"ipv4": {"originate-default-route": value}}},
    )


def red(evpn=None, irb=None):
    "RED with bd100 (its IRB irb), its IP-VRF advertising, with the leaves of evpn."
    ipvrf = advertise()
    ipvrf.update(evpn or {})
    return tenant("RED", 4001, ipvrf, REDISTRIBUTE, bd100(irb))


def services(*tenants):
    "The domain dc, tenants and MARK with its default route off."
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
            "l3vpn": list(tenants) + [mark(False)],
        }
    }


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


def add_vxlan(router, vni):
    "The VXLAN device vxlan<vni>, up in the bridge br<vni>."
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_l3vni(router, vni, vrf):
    "The L3VNI vni of vrf: VXLAN device vxlan<vni> in the bridge br<vni>, the SVI."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises("ip link set br%d up" % vni)
    add_vxlan(router, vni)


def add_subnet(router, name, vrf, address):
    "A dummy device name in vrf with address: a connected subnet of the VRF."
    router.cmd_raises("ip link add %s type dummy" % name)
    router.cmd_raises("ip link set %s master %s" % (name, vrf))
    router.cmd_raises("ip addr add %s dev %s" % (address, name))
    router.cmd_raises("ip link set %s up" % name)


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", "%s/24" % H1, "via 10.10.100.1")
    switch = tgen.add_switch("s-h1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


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
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    add_vrf(r1, "MARK", 90)
    add_l3vni(r1, 4009, "MARK")
    # an anycast MAC on RED's SVI: a route of the IRB's own address goes
    # out with RED's primary address and MAC (advertise-primary-ip)
    r1.cmd_raises("ip link add link br4001 name br4001-v0 type macvlan mode private")
    r1.cmd_raises("ip link set dev br4001-v0 address %s" % RED_VRR_MAC)
    r1.cmd_raises("ip link set dev br4001-v0 master RED")
    r1.cmd_raises("ip link set dev br4001-v0 up")
    add_subnet(r1, "red1", "RED", "10.10.1.1/24")
    add_subnet(r2, "red2", "RED", "10.20.1.1/24")
    r1.cmd_raises("ip link add br100 type bridge")
    r1.cmd_raises("ip link set br100 master RED")
    r1.cmd_raises("ip addr add 10.10.100.1/24 dev br100")
    r1.cmd_raises("ip link set br100 up")
    add_vxlan(r1, 100)
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master br100")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_l3vni_gone/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    r2.load_frr_config(
        os.path.join(CWD, "ipvrf_l3vni_gone/r2/frr.conf"),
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


def vtysh_json(router, cmd, daemon=None):
    """The JSON object of cmd at router; None where the reply is no JSON
    object (no output, "% bgpd unavailable"): no answer is no empty table,
    a check that reads None fails."""
    try:
        out = json.loads(router.vtysh_cmd(cmd, daemon=daemon))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def r1_rds(tgen, kind, key):
    """The RDs under which r2's EVPN table has r1's route key of type kind
    (r2's own RDs are 10.0.0.2:N), sorted; None where r2's bgpd did not
    answer (its answer counts its prefixes, numPrefix)."""
    out = vtysh_json(tgen.gears["r2"], "show bgp l2vpn evpn route type %s json" % kind)
    if out is None or "numPrefix" not in out:
        return None
    return sorted(
        rd
        for rd, entry in out.items()
        if isinstance(entry, dict)
        and not rd.startswith(LO["r2"] + ":")
        and key in entry
    )


def rt5_rds(tgen, net, want, plen=24):
    "A check: r1's RT-5 of net is at r2 under exactly the RDs want."

    def check():
        got = r1_rds(tgen, "prefix", rt5(net, plen))
        if got is None:
            return "no answer of r2's bgpd"
        return None if got == sorted(want) else "RT-5 of %s under %s" % (net, got)

    return check


def paths_of(tgen, kind, rd, key):
    """The paths of r1's route key under rd in r2's EVPN table (detail), []
    if none; None where r2's bgpd did not answer."""
    out = vtysh_json(
        tgen.gears["r2"], "show bgp l2vpn evpn route detail type %s json" % kind
    )
    if out is None:
        return None
    route = out.get(rd, {}).get(key)
    if not isinstance(route, dict):
        return []
    return [path for paths in route.get("paths", []) for path in paths]


def ecoms(path):
    return path.get("extendedCommunity", {}).get("string", "").split()


def check_session(tgen):
    out = vtysh_json(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json") or {}
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backend(r1, present=True):
    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        return None if ("bgpd" in out) == present else "bgpd backend: %s" % out

    return check


def vrf_l3vni(r1, vrf, want):
    "A check: bgpd runs the instance of vrf with the L3VNI want."

    def check():
        out = vtysh_json(r1, "show bgp vrfs %s json" % vrf)
        if out is None:
            return "no answer of r1's bgpd"
        got = out.get(vrf, {}).get("l3vni")
        return None if got == want else "instance of %s: l3vni %s" % (vrf, got)

    return check


def put(r1, tree):
    "The services tree becomes tree, beside the BGP of l3vpn default."
    edit_ok(r1, "replace", ROOT, with_base(tree, BASE))


def log_length(router):
    "The length of bgpd's log of router, to read what comes after."
    return len(router.run("cat %s/bgpd.log" % router.gearlogdir))


def log_since(router, at):
    "The lines of bgpd's log of router from the length at on."
    return router.run("cat %s/bgpd.log" % router.gearlogdir)[at:].splitlines()


def marker_rds(tgen):
    """The RDs under which MARK's default route is at r2 (r1's router-id:
    4009), None where r2's bgpd did not answer."""
    rds = r1_rds(tgen, "prefix", rt5("0.0.0.0", 0))
    if rds is None:
        return None
    return [rd for rd in rds if rd.endswith(":%d" % MARK_L3VNI)]


def marker(tgen):
    """MARK's default route announced, seen at r2, withdrawn, seen gone:
    what r1 sent before is at r2 (one session, in order)."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_session(tgen), "no session before the marker", count=90)
    edit_ok(r1, "merge", ROOT, {MODULE: {"l3vpn": [mark(True)]}})
    expect(
        lambda: None if marker_rds(tgen) else "no marker: %s" % marker_rds(tgen),
        "the marker did not reach r2",
        count=90,
    )
    edit_ok(r1, "merge", ROOT, {MODULE: {"l3vpn": [mark(False)]}})
    expect(
        lambda: None if marker_rds(tgen) == [] else "marker: %s" % marker_rds(tgen),
        "the marker stays at r2",
        count=90,
    )


def nlri_counts(lines, rd, key):
    """The announcements and withdrawals of the EVPN route key under rd in
    lines (bgp_debug_rdpfxpath2str(): "rcvd RD <rd> <prefix> ...", a
    withdrawal "rcvd UPDATE about RD <rd> <prefix> ... -- withdrawn")."""
    text = "RD %s %s " % (rd, key)
    announced = sum(1 for line in lines if (" rcvd " + text) in line)
    withdrawn = sum(
        1
        for line in lines
        if ("rcvd UPDATE about " + text) in line and "-- withdrawn" in line
    )
    return announced, withdrawn


def r1_imported(r1):
    """What changes when r1 removes the path of r2's subnet from its RED or
    installs one again: the prefix's version (the table's counter, taken
    by every best path run that changes the selection or the selected
    path's attributes). The path's lastUpdate epoch is no part of it: bgpd
    derives it from two clocks at every show, and two reads of an untouched
    path can differ by a second. None where r1 has no path or bgpd did not
    answer."""
    out = vtysh_json(r1, "show bgp vrf RED ipv4 unicast %s json" % R2_NET)
    paths = (out or {}).get("paths") or []
    if len(paths) != 1 or "version" not in out:
        return None
    return out["version"]


def mac_ip_form(tgen, what, mac, ip, rmac, nexthop):
    """A check: r1's MAC/IP route of mac and ip at r2 under bd100's RD has
    the next hop nexthop and with the Router's MAC rmac (not None) the
    L3VNI as its second label and RED's route target next to bd100's,
    without it (None) bd100's label and route target alone."""
    key = "[2]:[0]:[48]:[%s]:[32]:[%s]" % (mac, ip)
    if rmac:
        want = ("100/4001", ["RT:65000:100", "RT:65000:4001"], ["Rmac:" + rmac])
    else:
        want = ("100", ["RT:65000:100"], [])
    want += ([nexthop],)

    def check():
        paths = paths_of(tgen, "macip", BD_RD, key)
        if not paths:
            return "no MAC/IP route of %s at r2: %s" % (what, paths)
        got = ecoms(paths[0])
        form = (
            paths[0].get("vni"),
            sorted(c for c in got if c.startswith("RT:")),
            [c for c in got if c.startswith("Rmac:")],
            [n.get("ip") for n in paths[0].get("nexthops", [])],
        )
        return None if form == want else "%s: %s, not %s" % (what, form, want)

    return check


def h1_form(tgen, with_l3vni):
    """A check: h1's MAC/IP route at r2 has the next hop 10.0.0.1 (the
    tunnel source: a host is no primary-address route) and with the L3VNI
    its second label, RED's route target and RED's anycast MAC, without it
    bd100's label and route target alone."""
    mac = tgen.gears["h1"].run("cat /sys/class/net/h1-eth0/address").strip()
    rmac = RED_VRR_MAC if with_l3vni else None
    return mac_ip_form(tgen, "h1", mac, H1, rmac, LO["r1"])


def svi_form(tgen, with_l3vni):
    """A check: the route of bd100's own address (br100's MAC and
    10.10.100.1) at r2, with the L3VNI: its second label, RED's route
    target, RED's primary address as the next hop and the SVI's MAC of RED
    as the Router's MAC (bgp_evpn_get_rmac_nexthop(): advertise-primary-ip
    with an anycast MAC). Without it: bd100's label and route target alone
    and the tunnel source as the next hop."""
    r1 = tgen.gears["r1"]
    mac = r1.run("cat /sys/class/net/br100/address").strip()
    if with_l3vni:
        rmac = r1.run("cat /sys/class/net/br4001/address").strip()
        return mac_ip_form(tgen, "bd100's address", mac, BD_SVI_IP, rmac, RED_PIP)
    return mac_ip_form(tgen, "bd100's address", mac, BD_SVI_IP, None, LO["r1"])


def tunnel_ip_count(r1):
    """The references of r1's tunnel IP 10.0.0.1 in the Tunnel-ip database
    of `show bgp martian next-hop`, 0 without an entry; None where the
    section is missing (no answer of bgpd)."""
    lines = [l.strip() for l in r1.vtysh_cmd("show bgp martian next-hop").splitlines()]
    if "Tunnel-ip database:" not in lines:
        return None
    entry = re.compile(r"^addr: %s, count: (\d+)$" % re.escape(LO["r1"]))
    for line in lines[lines.index("Tunnel-ip database:") + 1 :]:
        found = entry.match(line)
        if found:
            return int(found.group(1))
    return 0


def tunnel_ip_is(r1, want):
    def check():
        got = tunnel_ip_count(r1)
        return None if got == want else "tunnel IP references %s, not %d" % (got, want)

    return check


def bgp_memory(r1):
    """The current allocations of bgpd's BGP node and BGP table (`show
    memory json`: the daemon, its memory groups, each a list of types),
    None where bgpd did not answer."""
    out = vtysh_json(r1, "show memory json", daemon="bgpd")
    groups = (out or {}).get("bgpd")
    if not isinstance(groups, dict):
        return None
    got = {}
    for group in groups.values():
        for entry in group if isinstance(group, list) else []:
            if entry.get("name") in ("BGP node", "BGP table"):
                got[entry["name"]] = entry.get("currentAllocations")
    return got if len(got) == 2 else None


def red_live(tgen):
    """RED as the module sets it up, its subnet at r2: each test below starts
    from it, whatever the one before left."""
    put(tgen.gears["r1"], services(red()))
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet at r2", count=90)


def vxlan4001(r1, present):
    "RED's VXLAN device vxlan4001 deleted, or made again in br4001."
    if present:
        add_vxlan(r1, 4001)
    else:
        r1.cmd_raises("ip link del vxlan4001")


#
# the tests
#


def test_base_instance_and_session(tgen):
    "RED with bd100: its subnet at r2, r2's subnet in r1's RED."
    r1 = tgen.gears["r1"]
    expect(backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    put(r1, services(red()))
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet at r2", count=90)
    expect(
        lambda: None if r1_imported(r1) else "r2's subnet not in r1's RED",
        "r1 imports r2's subnet",
    )


def test_automatic_route_target_format_not_in_effect(tgen):
    """A manual route target in each direction, then the RFC 8365 format of
    both automatic route targets, which are not in effect: r2 receives
    nothing of RED's subnet between two markers, and r1's path of r2's
    subnet is the one it had (no import again)."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    def rts(fmt=None):
        imp = {"as2": [{"global-admin": 65000, "local-admin": 4001}]}
        exp = {"as2": [{"global-admin": 65000, "local-admin": 901}]}
        if fmt:
            imp["auto-route-target-format"] = fmt
            exp["auto-route-target-format"] = fmt
        return {"route-target": {"import": imp, "export": exp}}

    put(r1, services(red(rts())))
    expect(
        lambda: None if r1_imported(r1) else "r2's subnet not in r1's RED",
        "r1 imports r2's subnet by the manual route target",
    )
    before = r1_imported(r1)
    marker(tgen)
    at = log_length(r2)
    put(r1, services(red(rts("rfc8365"))))
    marker(tgen)
    got = nlri_counts(log_since(r2, at), RED_AUTO, rt5(RED_NET))
    assert got == (0, 0), "r2 received RED's subnet %s times (announced, withdrawn)" % (
        got,
    )
    assert r1_imported(r1) == before, "r1 imported r2's subnet again: %s, was %s" % (
        r1_imported(r1),
        before,
    )
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet")


def test_local_routes_advertised_again_keep_no_node(tgen):
    """RED's advertise disable: the memory counts of bgpd's nodes and
    tables. advertise enable, gateway-ip enable and unset (RED's subnets
    advertised again unchanged, they have no gateway), advertise disable:
    the counts are the ones before."""
    r1 = tgen.gears["r1"]
    off = {"ip-prefix-routes": {"ipv4": {"advertise": "disable"}}}
    put(r1, services(red(off)))
    expect(rt5_rds(tgen, RED_NET, []), "RED's subnet with advertise disable")
    marker(tgen)
    before = bgp_memory(r1)
    assert before is not None, "no memory counts of bgpd"

    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet")
    put(r1, services(red(advertise({"gateway-ip": "enable"}))))
    marker(tgen)
    put(r1, services(red()))
    marker(tgen)
    put(r1, services(red(off)))
    expect(rt5_rds(tgen, RED_NET, []), "RED's subnet withdrawn")
    marker(tgen)
    expect(
        lambda: (
            None
            if bgp_memory(r1) == before
            else "%s, before %s" % (bgp_memory(r1), before)
        ),
        "bgpd keeps nodes of withdrawn routes",
    )
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet again")


def test_host_route_without_the_l3vni(tgen):
    """h1's MAC/IP route and the route of bd100's own address (its IRB's
    unique set) carry RED's L3VNI, the latter RED's primary address
    10.0.0.11 as its next hop. vxlan4001 deleted: both go out again with
    bd100's label and route target alone, no Router's MAC, the latter with
    the tunnel source 10.0.0.1 as its next hop. Made again: with the
    L3VNI's, the latter with the primary address again."""
    r1, h1 = tgen.gears["r1"], tgen.gears["h1"]
    red_live(tgen)
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"ipv4": {"address": [BD_SVI_IP + "/24"]}},
    }
    put(r1, services(red({"advertise-primary-ip": {"address": RED_PIP}}, irb)))
    h1.run("ping -c 2 -W 1 10.10.100.1")
    expect(h1_form(tgen, True), "with the L3VNI", count=90)
    expect(svi_form(tgen, True), "bd100's address with the L3VNI", count=90)
    vxlan4001(r1, False)
    expect(rt5_rds(tgen, RED_NET, []), "RED's subnet without its L3VNI")
    expect(h1_form(tgen, False), "without the L3VNI")
    expect(svi_form(tgen, False), "bd100's address without the L3VNI")
    vxlan4001(r1, True)
    expect(vrf_l3vni(r1, "RED", 4001), "RED's L3VNI back", count=90)
    expect(h1_form(tgen, True), "with the L3VNI again")
    expect(svi_form(tgen, True), "bd100's address with the L3VNI again")
    red_live(tgen)


def test_tunnel_ip_reference_of_the_l3vni(tgen):
    """The references of the tunnel IP: one fewer with RED's L3VNI gone,
    the same again with it back, twice."""
    r1 = tgen.gears["r1"]
    red_live(tgen)
    # bd100, RED and MARK
    live = 3
    expect(tunnel_ip_is(r1, live), "the references with RED live")
    for _ in range(2):
        vxlan4001(r1, False)
        expect(vrf_l3vni(r1, "RED", 0), "RED's L3VNI gone")
        expect(tunnel_ip_is(r1, live - 1), "RED's reference released")
        vxlan4001(r1, True)
        expect(vrf_l3vni(r1, "RED", 4001), "RED's L3VNI back", count=90)
        expect(tunnel_ip_is(r1, live), "RED's reference taken again")


def test_edit_after_zebra_restarted_without_the_l3vni(tgen):
    """zebra restarted while vxlan4001 is gone: RED's subnet withdrawn, RED
    has no L3VNI. An address of advertise-primary-ip at RED: still no
    route of RED at r2 (after a marker), no L3VNI. vxlan4001 made again:
    RED's subnet at r2."""
    r1 = tgen.gears["r1"]
    red_live(tgen)
    r1.net.killRouterDaemons(["zebra"])
    vxlan4001(r1, False)
    error = r1.net.startRouterDaemons(["zebra"])
    assert not error, "starting zebra: %s" % error
    expect(lambda: check_session(tgen), "no session after zebra's restart", count=90)
    expect(rt5_rds(tgen, RED_NET, []), "RED's subnet without its L3VNI", count=120)
    expect(vrf_l3vni(r1, "RED", 0), "RED holds an L3VNI zebra does not have")

    put(r1, services(red({"advertise-primary-ip": {"address": "10.0.0.11"}})))
    marker(tgen)
    result = rt5_rds(tgen, RED_NET, [])()
    assert result is None, "RED published without its L3VNI: %s" % result
    result = vrf_l3vni(r1, "RED", 0)()
    assert result is None, "RED after the edit: %s" % result

    vxlan4001(r1, True)
    expect(vrf_l3vni(r1, "RED", 4001), "RED's L3VNI back", count=90)
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet back")
    put(r1, services(red()))


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
