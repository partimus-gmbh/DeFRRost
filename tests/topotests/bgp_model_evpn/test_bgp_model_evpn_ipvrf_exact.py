#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The IP-VRFs and bridge domains of a model bgpd (r1: zebra, mgmtd, bgpd
--model) in one commit each: what r2 receives between two markers, the
VRF device of a tenant away and back, the duplicate address detection
of the tree beside a local Ethernet segment, rt2-irb-model send at its
levels, an L3VNI swap with a VRF device absent, bgpd and zebra restarted.

r2 is a VTEP with the L3VNIs 4001 (VRF RED) and 4002 (VRF BLUE),
the observer. Its log holds every EVPN NLRI it receives (debug bgp
updates in): a test counts the announcements and withdrawals of one
route by RD between two markers. A marker is the default route of the
tenant MARK (L3VNI 4009, on r1 only), announced and seen at r2, then
withdrawn: on the one session, everything r1 sent before it is at r2.

r1 has the VRFs RED (vxlan4001, SVI br4001, the subnet 10.10.1.0/24 on
red1, the bridge domain br100 with 10.10.100.0/24 and h1 behind it on
hostbond1), BLUE (vxlan4002, br4002, 10.10.2.0/24 on blue1) and MARK.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import static_model
from lib import topotest
from lib.mgmt_edit import config, edit_ok, edits_ok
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
BLUE_NET = "10.10.2.0"
BD_NET = "10.10.100.0"
EXTRA = "10.10.9.0"
RED_AUTO = "10.0.0.1:4001"
RT3 = "[3]:[0]:[32]:[10.0.0.1]"
MARK_L3VNI = 4009
# a static route of RED with a gateway: its RT-5 carries a gateway IP
# overlay index under gateway-ip enable, a connected subnet's never does
STATIC_NET = "10.10.7.0"
RED_GW = "10.10.1.2"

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

# with RED's static routes as well
WITH_STATIC = {
    "address-family": {
        "ipv4-unicast": {
            "redistribute": [{"protocol": "connected"}, {"protocol": "static"}]
        }
    }
}

# with a network that needs no route of the RIB behind it
WITH_NETWORK = {
    "network-requires-rib-route": False,
    "address-family": {
        "ipv4-unicast": {
            "redistribute": [{"protocol": "connected"}],
            "network": [{"prefix": EXTRA + "/24"}],
        }
    },
}


def rt5(net, plen=24):
    "The key of the RT-5 of net (prefixevpn_prefix2str(), lib/prefix.c)."
    return "[5]:[0]:[%d]:[%s]" % (plen, net)


def advertise(extra=None):
    "ip-prefix-routes with IPv4 advertise enable and the leaves of extra."
    family = {"advertise": "enable"}
    family.update(extra or {})
    return {"ip-prefix-routes": {"ipv4": family}}


def as2_rd(number):
    return {"rd": {"as2": {"administrator": 65000, "assigned-number": number}}}


def tenant(name, l3vni, evpn=None, bgp=None, vpls=None, tenant_evpn=None):
    """The l3vpn name on the VRF name: its IP-VRF in dc with l3vni and the
    leaves of evpn, its BGP container bgp, its bridge domains vpls, its
    tenant-wide evpn container tenant_evpn."""
    ipvrf = {"l3vni": l3vni}
    ipvrf.update(evpn or {})
    entry = {"name": name, "domain": [{"name": "dc", "evpn": ipvrf}]}
    if bgp:
        entry["frr-bgp:bgp"] = bgp
    if vpls:
        entry["vpls"] = vpls
    if tenant_evpn:
        entry["evpn"] = tenant_evpn
    return entry


def bd100(evpn=None):
    "The bridge domain bd100 of RED with VNI 100 and the leaves of evpn."
    leaves = {"vni": 100}
    leaves.update(evpn or {})
    return [{"name": "bd100", "domain": [{"name": "dc", "evpn": leaves}]}]


def mark(on):
    "The tenant MARK, its default route on or off."
    value = "enable" if on else "disable"
    return tenant(
        "MARK",
        MARK_L3VNI,
        {"ip-prefix-routes": {"ipv4": {"originate-default-route": value}}},
    )


def red(evpn=None, bgp=REDISTRIBUTE, vpls=None, l3vni=4001, tenant_evpn=None):
    return tenant(
        "RED",
        l3vni,
        evpn if evpn is not None else advertise(),
        bgp,
        vpls,
        tenant_evpn,
    )


def blue(evpn=None, bgp=REDISTRIBUTE, l3vni=4002):
    return tenant("BLUE", l3vni, evpn if evpn is not None else advertise(), bgp)


def services(*tenants, domain_evpn=None, node_evpn=None):
    "The domain dc, tenants and MARK with its default route off."
    domain = {"name": "dc", "transport": {"vxlan": {}}}
    if domain_evpn:
        domain["evpn"] = domain_evpn
    tree = {"domain": [domain], "l3vpn": list(tenants) + [mark(False)]}
    if node_evpn:
        tree["evpn"] = node_evpn
    return {MODULE: tree}


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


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
    r1 = tgen.gears["r1"]
    add_vrf(r1, "MARK", 90)
    add_l3vni(r1, 4009, "MARK")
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
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master br100")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_exact/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf_exact/r2/frr.conf"),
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


def r1_rds(tgen, kind, needle):
    """The RDs under which r2's EVPN table has a route of r1 of type kind
    (prefix, multicast, macip) whose key holds needle (r2's own RDs are
    10.0.0.2:N), sorted. None where r2's bgpd did not answer (its answer
    counts its prefixes, numPrefix)."""
    out = tgen.gears["r2"].vtysh_json("show bgp l2vpn evpn route type %s json" % kind)
    if out is None or "numPrefix" not in out:
        return None
    rds = []
    for rd, entry in out.items():
        if not isinstance(entry, dict) or rd.startswith(LO["r2"] + ":"):
            continue
        if any(p.startswith("[") and needle in p for p in entry):
            rds.append(rd)
    return sorted(rds)


def rt5_rds(tgen, net, want, plen=24):
    "A check: r1's RT-5 of net is at r2 under exactly the RDs want."

    def check():
        got = r1_rds(tgen, "prefix", rt5(net, plen))
        if got is None:
            return "no answer of r2's bgpd"
        return None if got == sorted(want) else "RT-5 of %s under %s" % (net, got)

    return check


def rt3_rds(tgen, want):
    "A check: r1's RT-3 is at r2 under exactly the RDs want."

    def check():
        got = r1_rds(tgen, "multicast", RT3)
        if got is None:
            return "no answer of r2's bgpd"
        return None if got == sorted(want) else "RT-3 of r1 under %s" % got

    return check


def paths_of(tgen, kind, rd, key):
    """The paths of r1's route key under rd in r2's EVPN table (detail), []
    if none, also where r2's bgpd did not answer: every caller wants a path."""
    out = tgen.gears["r2"].vtysh_json(
        "show bgp l2vpn evpn route detail type %s json" % kind
    )
    route = (out or {}).get(rd, {}).get(key)
    if not isinstance(route, dict):
        return []
    return [path for paths in route.get("paths", []) for path in paths]


def ecoms(path):
    return path.get("extendedCommunity", {}).get("string", "").split()


def rt5_rts(tgen, net, rd, want):
    "A check: r1's RT-5 of net under rd at r2 carries exactly the route targets want."

    def check():
        paths = paths_of(tgen, "prefix", rd, rt5(net))
        if not paths:
            return "no RT-5 of %s under %s" % (net, rd)
        got = sorted(c for c in ecoms(paths[0]) if c.startswith("RT:"))
        if got == sorted(want):
            return None
        return "RT-5 of %s under %s: route targets %s" % (net, rd, got)

    return check


def rt5_gateway(tgen, net, rd, want):
    "A check: r1's RT-5 of net under rd at r2 with the gateway IP want (None: none)."

    def check():
        paths = paths_of(tgen, "prefix", rd, rt5(net))
        if not paths:
            return "no RT-5 of %s under %s" % (net, rd)
        got = paths[0].get("gatewayIP")
        if got == want:
            return None
        return "RT-5 of %s under %s: gateway IP %s" % (net, rd, got)

    return check


def r2_vrf_has(tgen, vrf, prefix, present=True):
    "A check: r2's BGP table of vrf has prefix (imported from EVPN), or not."

    def check():
        out = tgen.gears["r2"].vtysh_json("show bgp vrf %s ipv4 unicast json" % vrf)
        if out is None or not isinstance(out.get("routes"), dict):
            return "no answer of r2's bgpd for VRF %s" % vrf
        has = prefix in out["routes"]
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
        out = r1.vtysh_json("show bgp vrfs %s json" % vrf)
        if out is None:
            return "no answer of r1's bgpd"
        got = out.get(vrf, {}).get("l3vni") if out.get(vrf) else None
        return None if got == want else "instance of %s: l3vni %s" % (vrf, got)

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_json("show bgp neighbors 192.168.1.1 json") or {}
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backend(r1, present=True):
    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        return None if ("bgpd" in out) == present else "bgpd backend: %s" % out

    return check


def put(r1, tree):
    "The services tree becomes tree, beside the BGP of l3vpn default."
    edit_ok(r1, "replace", ROOT, with_base(tree, BASE))


#
# the stream r2 received
#


def log_length(router):
    "The length of bgpd's log of router, to read what comes after."
    return len(router.run("cat %s/bgpd.log" % router.gearlogdir))


def log_since(router, at):
    "The lines of bgpd's log of router from the length at on."
    return router.run("cat %s/bgpd.log" % router.gearlogdir)[at:].splitlines()


def marker_rds(tgen):
    """The RDs under which MARK's default route is at r2: MARK's auto RD
    (r1's router-id:4009). Another tenant's default route has the same key
    under its own RD and is no marker. None where r2's bgpd did not
    answer."""
    suffix = ":%d" % MARK_L3VNI
    rds = r1_rds(tgen, "prefix", rt5("0.0.0.0", 0))
    if rds is None:
        return None
    return [rd for rd in rds if rd.endswith(suffix)]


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


def sessions_up(tgen):
    "How many times r2's session to r1 came up so far."
    out = tgen.gears["r2"].vtysh_json("show bgp neighbors 192.168.1.1 json") or {}
    return out.get("192.168.1.1", {}).get("connectionsEstablished")


def stream_start(tgen):
    """A marker, then where r2's log and its session to r1 stand: the
    session's counts of establishments and drops (show bgp neighbors)."""
    marker(tgen)
    out = json.loads(tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json"))[
        "192.168.1.1"
    ]
    assert out["bgpState"] == "Established", out["bgpState"]
    return (
        log_length(tgen.gears["r2"]),
        out["connectionsEstablished"],
        out["connectionsDropped"],
    )


def stream_end(tgen, at, resets=0):
    """A marker, then the lines r2 logged since at (stream_start()). The
    session to r1 must be established and have dropped and come up again
    exactly resets times in between: a new session carries r1's whole table
    again, and a count of what r2 received would hold every route once more;
    a session that dropped and stayed down would let the marker vanish
    without r1 having sent anything. The marker's withdrawal is read again
    from an answer of r2 that parses: a failed show is no empty table."""
    marker(tgen)
    length, ups, drops = at
    out = json.loads(tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json"))[
        "192.168.1.1"
    ]
    assert out["bgpState"] == "Established", (
        "the session to r1 is %s after the marker" % out["bgpState"]
    )
    got = (
        out["connectionsEstablished"] - ups,
        out["connectionsDropped"] - drops,
    )
    assert got == (resets, resets), (
        "the session to r1 came up %d and dropped %d times inside the measured "
        "window, expected %d: the counts would include its table sent again"
        % (got[0], got[1], resets)
    )
    rib = json.loads(
        tgen.gears["r2"].vtysh_cmd("show bgp l2vpn evpn route type prefix json")
    )
    suffix = ":%d" % MARK_L3VNI
    held = [
        rd
        for rd, entry in rib.items()
        if rd.endswith(suffix)
        and isinstance(entry, dict)
        and any(p.startswith("[") and rt5("0.0.0.0", 0) in p for p in entry)
    ]
    assert held == [], "the marker is still at r2 under %s" % held
    return log_since(tgen.gears["r2"], length)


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


def counted(lines, rd, key, want):
    got = nlri_counts(lines, rd, key)
    assert got == want, "r2 received %s %s %s times (announced, withdrawn), not %s" % (
        key,
        rd,
        got,
        want,
    )


#
# the tests
#


def test_base_instance_and_session(tgen):
    r1 = tgen.gears["r1"]
    expect(backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    put(r1, services(red()))
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet at r2", count=90)


def test_router_id_and_rd_of_a_bridge_domain_in_one_commit(tgen):
    """The router-id and bd100's RD (rd auto-index 150) in one commit: r2
    receives bd100's RT-3 under the final RD 10.0.0.11:150 once and under
    no RD in between (10.0.0.11:100, 10.0.0.1:150), nothing again under the
    old one. The router-id resets the session: r2 drops the old RD with the
    session or by one withdrawal. Back in one commit."""
    r1 = tgen.gears["r1"]
    put(r1, services(red(vpls=bd100())))
    expect(rt3_rds(tgen, ["10.0.0.1:100"]), "bd100's RT-3", count=90)
    at = stream_start(tgen)
    edits_ok(
        r1,
        [
            (
                "replace",
                ROOT,
                with_base(services(red(vpls=bd100({"rd": {"auto-index": 150}}))), BASE),
            ),
            ("merge", BGP, {"frr-bgp:bgp": {"router-id": "10.0.0.11"}}),
        ],
    )
    expect(
        rt3_rds(tgen, ["10.0.0.11:150"]), "bd100's RT-3 under the final RD", count=90
    )
    # the router-id change resets the session once
    lines = stream_end(tgen, at, resets=1)
    counted(lines, "10.0.0.11:150", RT3, (1, 0))
    assert nlri_counts(lines, "10.0.0.11:100", RT3)[0] == 0, "the new router-id first"
    assert nlri_counts(lines, "10.0.0.1:150", RT3)[0] == 0, "the new index first"
    announced, withdrawn = nlri_counts(lines, "10.0.0.1:100", RT3)
    assert announced == 0 and withdrawn <= 1, (announced, withdrawn)

    edits_ok(
        r1,
        [
            ("replace", ROOT, with_base(services(red(vpls=bd100())), BASE)),
            ("merge", BGP, {"frr-bgp:bgp": {"router-id": "10.0.0.1"}}),
        ],
    )
    expect(rt3_rds(tgen, ["10.0.0.1:100"]), "bd100's RT-3 back", count=90)
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet back", count=90)


def test_rd_of_an_ip_vrf_changed(tgen):
    """RED's configured RD changed, then its rd auto-index: r2 receives
    RED's subnet withdrawn once under the old RD and announced once under
    the new, nothing else of it."""
    r1 = tgen.gears["r1"]
    for old, new, old_text, new_text in (
        (as2_rd(41), as2_rd(42), "65000:41", "65000:42"),
        (
            {"rd": {"auto-index": 77}},
            {"rd": {"auto-index": 78}},
            "10.0.0.1:77",
            "10.0.0.1:78",
        ),
    ):
        put(r1, services(red(evpn=dict(advertise(), **old))))
        expect(rt5_rds(tgen, RED_NET, [old_text]), "RED under %s" % old_text)
        at = stream_start(tgen)
        put(r1, services(red(evpn=dict(advertise(), **new))))
        expect(rt5_rds(tgen, RED_NET, [new_text]), "RED under %s" % new_text)
        lines = stream_end(tgen, at)
        counted(lines, old_text, rt5(RED_NET), (0, 1))
        counted(lines, new_text, rt5(RED_NET), (1, 0))
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED back under its L3VNI")


def test_type5_off_and_a_network_added_in_one_commit(tgen):
    """advertise disable and a network added in one commit: the network is
    never announced, RED's subnet withdrawn once. Then the RD changed and
    the network removed in one commit: the network withdrawn once under the
    old RD and never announced under the new one."""
    r1 = tgen.gears["r1"]
    off = {"ip-prefix-routes": {"ipv4": {"advertise": "disable"}}}
    at = stream_start(tgen)
    put(r1, services(red(evpn=off, bgp=WITH_NETWORK)))
    expect(rt5_rds(tgen, RED_NET, []), "RED's subnet with advertise disable")
    lines = stream_end(tgen, at)
    counted(lines, RED_AUTO, rt5(EXTRA), (0, 0))
    counted(lines, RED_AUTO, rt5(RED_NET), (0, 1))

    put(r1, services(red(bgp=WITH_NETWORK)))
    expect(rt5_rds(tgen, EXTRA, [RED_AUTO]), "the network at r2")
    at = stream_start(tgen)
    put(r1, services(red(evpn=dict(advertise(), **as2_rd(43)))))
    expect(rt5_rds(tgen, RED_NET, ["65000:43"]), "RED's subnet under the new RD")
    expect(rt5_rds(tgen, EXTRA, []), "the network stays at r2")
    lines = stream_end(tgen, at)
    counted(lines, "65000:43", rt5(EXTRA), (0, 0))
    counted(lines, RED_AUTO, rt5(EXTRA), (0, 1))
    counted(lines, "65000:43", rt5(RED_NET), (1, 0))
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED back under its L3VNI")


def test_route_target_list_changed(tgen):
    """RED's export route targets 901 and 902 become 902 and 903: r2
    receives RED's subnet once, with exactly the final set (the automatic
    route target stays out while manual ones are set)."""
    r1 = tgen.gears["r1"]

    def rts(*numbers):
        values = [{"global-admin": 65000, "local-admin": n} for n in numbers]
        return {"route-target": {"export": {"as2": values}}}

    put(r1, services(red(evpn=dict(advertise(), **rts(901, 902)))))
    expect(
        rt5_rts(tgen, RED_NET, RED_AUTO, ["RT:65000:901", "RT:65000:902"]),
        "the first set at r2",
    )
    at = stream_start(tgen)
    put(r1, services(red(evpn=dict(advertise(), **rts(902, 903)))))
    expect(
        rt5_rts(tgen, RED_NET, RED_AUTO, ["RT:65000:902", "RT:65000:903"]),
        "the final set at r2",
    )
    lines = stream_end(tgen, at)
    counted(lines, RED_AUTO, rt5(RED_NET), (1, 0))
    put(r1, services(red()))
    expect(r2_vrf_has(tgen, "RED", RED_NET + "/24"), "r2 imports RED's subnet again")


def test_gateway_ip_and_readvertise_moves(tgen):
    """gateway-ip enable, then unset: RED's static route via RED_GW is
    announced once in the new form each time, with the gateway IP, then
    without, and never withdrawn: the gateway IP is no part of the route
    key (RFC 9136 section 3.1), one UPDATE replaces the route. RED's
    connected subnet has no gateway, its route stays as it is: nothing of
    it at r2. readvertise-evpn-routes disable touches no local route:
    nothing of RED's subnet at r2; unset."""
    r1 = tgen.gears["r1"]
    route = "%s/24 %s" % (STATIC_NET, RED_GW)
    static_model.config(r1, "configure terminal\nvrf RED\nip route %s\n" % route)
    put(r1, services(red(bgp=WITH_STATIC)))
    expect(rt5_gateway(tgen, STATIC_NET, RED_AUTO, None), "RED's static route")

    at = stream_start(tgen)
    put(r1, services(red(evpn=advertise({"gateway-ip": "enable"}), bgp=WITH_STATIC)))
    expect(state_has(r1, "advertise ipv4 unicast gateway-ip"), "gateway-ip")
    expect(rt5_gateway(tgen, STATIC_NET, RED_AUTO, RED_GW), "the gateway IP at r2")
    lines = stream_end(tgen, at)
    counted(lines, RED_AUTO, rt5(STATIC_NET), (1, 0))
    counted(lines, RED_AUTO, rt5(RED_NET), (0, 0))
    expect(rt5_gateway(tgen, RED_NET, RED_AUTO, None), "RED's subnet, no gateway")

    at = stream_start(tgen)
    put(r1, services(red(bgp=WITH_STATIC)))
    expect(state_has(r1, "advertise ipv4 unicast gateway-ip", False), "gateway-ip")
    expect(rt5_gateway(tgen, STATIC_NET, RED_AUTO, None), "the gateway IP gone")
    lines = stream_end(tgen, at)
    counted(lines, RED_AUTO, rt5(STATIC_NET), (1, 0))
    counted(lines, RED_AUTO, rt5(RED_NET), (0, 0))

    static_model.config(r1, "configure terminal\nvrf RED\nno ip route %s\n" % route)
    put(r1, services(red()))
    expect(rt5_rds(tgen, STATIC_NET, []), "RED's static route stays at r2")
    expect(state_has(r1, "advertise ipv4 unicast"), "gateway-ip unset")
    at = stream_start(tgen)
    put(r1, services(red(evpn=advertise({"readvertise-evpn-routes": "disable"}))))
    expect(state_has(r1, "advertise ipv4 unicast skip-evpn-imported"), "readvertise")
    lines = stream_end(tgen, at)
    counted(lines, RED_AUTO, rt5(RED_NET), (0, 0))
    put(r1, services(red()))
    expect(state_has(r1, "advertise ipv4 unicast"), "readvertise unset")
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet")


def h1_routes(tgen):
    """r1's RT-2 of h1 at r2 under bd100's RD: (the path of the MAC-only
    route, the path of the MAC/IP route), None where missing."""
    mac = tgen.gears["h1"].run("cat /sys/class/net/h1-eth0/address").strip()
    mac_only = "[2]:[0]:[48]:[%s]" % mac
    mac_ip = "[2]:[0]:[48]:[%s]:[32]:[%s]" % (mac, H1)
    found = []
    for key in (mac_only, mac_ip):
        paths = paths_of(tgen, "macip", "10.0.0.1:100", key)
        found.append(paths[0] if paths else None)
    return tuple(found)


def rt2_form(tgen, symmetric):
    """A check: h1's MAC/IP route at r2 carries the L3VNI as its second
    label, r1's Router's MAC (RED's SVI br4001) and RED's route target
    65000:4001 next to bd100's 65000:100 (symmetric), or bd100's alone
    without a Router's MAC; the MAC-only route carries bd100's alone,
    always."""
    rmac = "Rmac:" + tgen.gears["r1"].run("cat /sys/class/net/br4001/address").strip()

    def form(path):
        got = ecoms(path)
        return (
            path.get("vni"),
            sorted(c for c in got if c.startswith("RT:")),
            [c for c in got if c.startswith("Rmac:")],
        )

    def check():
        mac_only, mac_ip = h1_routes(tgen)
        if not mac_only or not mac_ip:
            return "h1's routes at r2: %s %s" % (mac_only, mac_ip)
        if form(mac_only) != ("100", ["RT:65000:100"], []):
            return "MAC-only route: %s" % (form(mac_only),)
        if symmetric:
            want = ("100/4001", ["RT:65000:100", "RT:65000:4001"], [rmac])
        else:
            want = ("100", ["RT:65000:100"], [])
        if form(mac_ip) == want:
            return None
        return "MAC/IP route: %s, not %s" % (form(mac_ip), want)

    return check


@pytest.mark.parametrize(
    "level",
    ["node", "domain", "tenant", "ip-vrf"],
)
def test_rt2_send_at_its_levels(tgen, level):
    """rt2-irb-model send asymmetric-only at one level: h1's MAC/IP route
    at r2 without Label2 and Router's MAC; prefer-symmetric at the IP-VRF
    over it (the most specific wins): with both; unset: with both."""
    r1 = tgen.gears["r1"]
    h1 = tgen.gears["h1"]
    send = {"rt2-irb-model": {"send": "asymmetric-only"}}
    put(r1, services(red(vpls=bd100())))
    h1.run("ping -c 2 -W 1 10.10.100.1")
    expect(rt2_form(tgen, True), "unset: symmetric", count=90)

    def tree(asym_level, ipvrf=None):
        evpn = advertise()
        evpn.update(ipvrf or {})
        kwargs = {}
        if asym_level == "ip-vrf":
            evpn.update(send)
        tenant_evpn = send if asym_level == "tenant" else None
        if asym_level == "domain":
            kwargs["domain_evpn"] = send
        if asym_level == "node":
            kwargs["node_evpn"] = send
        return services(red(evpn=evpn, vpls=bd100(), tenant_evpn=tenant_evpn), **kwargs)

    put(r1, tree(level))
    h1.run("ping -c 2 -W 1 10.10.100.1")
    expect(rt2_form(tgen, False), "%s asymmetric-only" % level)
    if level != "ip-vrf":
        put(r1, tree(level, {"rt2-irb-model": {"send": "prefer-symmetric"}}))
        expect(rt2_form(tgen, True), "the IP-VRF over the %s" % level)
    put(r1, services(red(vpls=bd100())))
    expect(rt2_form(tgen, True), "unset again")


def test_subnet_removed_while_the_vrf_is_away(tgen):
    """bd100 advertises its subnet into RED; RED's VRF device deleted: the
    subnet and RED's default route gone at r2; br100's address removed
    while RED is away; RED made again with its devices: RED's default route
    is back at r2, the removed subnet is not; the address added again: the
    subnet is back; advertise-subnet-prefix-route unset: the subnet gone."""
    r1 = tgen.gears["r1"]
    evpn = advertise({"originate-default-route": "enable"})
    subnet = bd100({"advertise-subnet-prefix-route": "enable"})
    put(r1, services(red(evpn=evpn, bgp=None, vpls=subnet)))
    expect(rt5_rds(tgen, BD_NET, [RED_AUTO]), "br100's subnet at r2")
    expect(rt5_rds(tgen, "0.0.0.0", [RED_AUTO], 0), "RED's default route at r2")

    r1.cmd_raises("ip link del RED")
    expect(rt5_rds(tgen, BD_NET, []), "br100's subnet stays without the VRF")
    expect(rt5_rds(tgen, "0.0.0.0", [], 0), "RED's default stays without the VRF")
    r1.cmd_raises("ip addr del 10.10.100.1/24 dev br100")

    add_vrf(r1, "RED", 10)
    for dev in ("br4001", "br100", "red1"):
        r1.cmd_raises("ip link set %s master RED" % dev)
    r1.cmd_raises("ip addr replace 10.10.1.1/24 dev red1")
    expect(vrf_l3vni(r1, "RED", 4001), "RED's L3VNI back", count=90)
    expect(rt5_rds(tgen, "0.0.0.0", [RED_AUTO], 0), "RED's default route back")
    # what r1 sent with the default route is at r2 after a marker
    marker(tgen)
    result = rt5_rds(tgen, BD_NET, [])()
    assert result is None, "the removed subnet came back: %s" % result

    r1.cmd_raises("ip addr add 10.10.100.1/24 dev br100")
    expect(rt5_rds(tgen, BD_NET, [RED_AUTO]), "br100's subnet again")
    # RED without redistribute connected: br100's subnet is at r2 only by
    # advertise-subnet-prefix-route of bd100
    put(r1, services(red(evpn=evpn, bgp=None, vpls=bd100())))
    expect(rt5_rds(tgen, BD_NET, []), "br100's subnet unset")
    put(r1, services(red()))
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED's subnet")


def show_evpn(r1):
    """zebra's `show evpn json`, None where the reply is no JSON object: a
    failed show is no empty answer."""
    return r1.vtysh_json("show evpn json")


def not_applied(r1, present):
    """A check: zebra shows the tree's DAD as not applied, with the path of
    the domain dc's DAD set (its key included), or not."""
    dad = ROOT + "/domain[name='dc']/evpn/duplicate-address-detection"

    def check():
        out = show_evpn(r1)
        if out is None:
            return "no reply to show evpn json"
        got = out.get("servicesEvpnNotApplied")
        if not present:
            return None if got is None else "servicesEvpnNotApplied %s" % got
        paths = [entry.get("path") for entry in got or []]
        if paths == [dad]:
            return None
        return "servicesEvpnNotApplied %s" % got

    return check


def test_dad_not_applied_with_a_local_segment(tgen):
    """DAD unset (detect) and no local segment: zebra applies it, no field.
    hostbond1 gets an ES: the field names the tree's DAD as not applied.
    detect disable: no field; enable: the field; the ES removed: no field,
    and zebra detects again."""
    r1 = tgen.gears["r1"]
    dad = ROOT + "/domain[name='dc']/evpn/duplicate-address-detection"
    expect(not_applied(r1, False), "no segment")
    config(r1, "configure terminal\ninterface hostbond1\nevpn mh es-id 1\n")
    expect(not_applied(r1, True), "a local segment")
    put(
        r1,
        services(
            red(), domain_evpn={"duplicate-address-detection": {"detect": "disable"}}
        ),
    )
    expect(not_applied(r1, False), "detect disable")
    put(
        r1,
        services(
            red(), domain_evpn={"duplicate-address-detection": {"detect": "enable"}}
        ),
    )
    expect(not_applied(r1, True), "detect enable")
    config(r1, "configure terminal\ninterface hostbond1\nno evpn mh es-id 1\n")
    expect(not_applied(r1, False), "the segment removed")

    def detects():
        got = (show_evpn(r1) or {}).get("isDuplicateAddrDetection")
        return None if got is True else "isDuplicateAddrDetection %s" % got

    expect(detects, "zebra does not detect again")
    edit_ok(r1, "remove", dad)
    expect(not_applied(r1, False), "unset without a segment")


def test_l3vni_swap_with_a_vrf_device_absent(tgen):
    """RED and BLUE live; BLUE's VRF device deleted; RED and BLUE exchange
    their L3VNIs in one commit, br4002 moved to RED: RED is live with 4002
    at r2 (r2 imports its subnet into BLUE), BLUE is not. BLUE made again
    with br4001: BLUE is live with 4001. Swapped back with both present."""
    r1 = tgen.gears["r1"]
    put(r1, services(red(), blue()))
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED at r2")
    expect(rt5_rds(tgen, BLUE_NET, ["10.0.0.1:4002"]), "BLUE at r2")

    r1.cmd_raises("ip link del BLUE")
    expect(rt5_rds(tgen, BLUE_NET, []), "BLUE stays without its VRF")
    r1.cmd_raises("ip link set br4001 nomaster")
    r1.cmd_raises("ip link set br4002 master RED")
    put(r1, services(red(l3vni=4002), blue(l3vni=4001)))
    expect(vrf_l3vni(r1, "RED", 4002), "RED's new L3VNI", count=90)
    expect(rt5_rds(tgen, RED_NET, ["10.0.0.1:4002"]), "RED under its new auto RD")
    expect(r2_vrf_has(tgen, "BLUE", RED_NET + "/24"), "r2 imports RED into BLUE")
    expect(r2_vrf_has(tgen, "RED", RED_NET + "/24", False), "RED's subnet in r2's RED")
    expect(rt5_rds(tgen, BLUE_NET, []), "BLUE published without its VRF")

    add_vrf(r1, "BLUE", 20)
    r1.cmd_raises("ip link set br4001 master BLUE")
    r1.cmd_raises("ip link set blue1 master BLUE")
    r1.cmd_raises("ip addr replace 10.10.2.1/24 dev blue1")
    expect(vrf_l3vni(r1, "BLUE", 4001), "BLUE's new L3VNI", count=90)
    expect(rt5_rds(tgen, BLUE_NET, [RED_AUTO]), "BLUE under its new auto RD")
    expect(r2_vrf_has(tgen, "RED", BLUE_NET + "/24"), "r2 imports BLUE into RED")

    r1.cmd_raises("ip link set br4001 master RED")
    r1.cmd_raises("ip link set br4002 master BLUE")
    put(r1, services(red(), blue()))
    expect(vrf_l3vni(r1, "RED", 4001), "RED back", count=90)
    expect(vrf_l3vni(r1, "BLUE", 4002), "BLUE back", count=90)
    expect(rt5_rds(tgen, RED_NET, [RED_AUTO]), "RED back at r2")
    expect(rt5_rds(tgen, BLUE_NET, ["10.0.0.1:4002"]), "BLUE back at r2")


def ipvrf_state(tgen):
    """What a cold start must give again: bgpd's state lines of RED and
    BLUE, their L3VNIs, and r1's RT-5 RDs at r2."""
    r1 = tgen.gears["r1"]
    l3vnis = {}
    for vrf in ("RED", "BLUE"):
        out = r1.vtysh_json("show bgp vrfs %s json" % vrf)
        # no answer differs from every answer, so the states differ
        l3vnis[vrf] = "no answer" if out is None else (out.get(vrf) or {}).get("l3vni")
    return {
        "state": sorted(l for l in state_lines(r1) if l),
        "l3vni": l3vnis,
        "red": r1_rds(tgen, "prefix", rt5(RED_NET)),
        "blue": r1_rds(tgen, "prefix", rt5(BLUE_NET)),
    }


def same_state(tgen, before):
    def check():
        now = ipvrf_state(tgen)
        return None if now == before else "after: %s, before: %s" % (now, before)

    return check


def test_bgpd_cold_start_against_live_edits(tgen):
    """The IP-VRF tree built by the live edits above; bgpd restarted takes
    mgmtd's running tree in one apply: the same state in bgpd and at r2."""
    r1 = tgen.gears["r1"]
    tree = services(
        red(evpn=dict(advertise(), **as2_rd(41)), vpls=bd100()),
        blue(evpn=advertise({"originate-default-route": "enable"})),
    )
    put(r1, tree)
    expect(rt5_rds(tgen, RED_NET, ["65000:41"]), "RED at r2")
    expect(rt5_rds(tgen, "0.0.0.0", ["10.0.0.1:4002"], 0), "BLUE's default at r2")
    before = ipvrf_state(tgen)
    r1.net.killRouterDaemons(["bgpd"])
    expect(backend(r1, False), "bgpd did not stop")
    r1.net.startRouterDaemons(["bgpd"])
    expect(backend(r1), "bgpd did not come back", count=90)
    expect(lambda: check_session(tgen), "no session after the restart", count=90)
    expect(same_state(tgen, before), "the cold start differs", count=90)


def test_zebra_restarted(tgen):
    """zebra restarted alone: it takes the tree from mgmtd again, bgpd gets
    the IP-VRFs replayed, the state in bgpd and at r2 is the one before."""
    r1 = tgen.gears["r1"]
    before = ipvrf_state(tgen)
    r1.net.killRouterDaemons(["zebra"])
    error = r1.net.startRouterDaemons(["zebra"])
    assert not error, "starting zebra: %s" % error
    expect(same_state(tgen, before), "the state after zebra's restart", count=120)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
