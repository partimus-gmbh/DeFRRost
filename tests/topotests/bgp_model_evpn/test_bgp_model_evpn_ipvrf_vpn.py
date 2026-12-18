#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A tenant of a model bgpd (r1: zebra, mgmtd, bgpd --model) that exports
its routes to VPN and advertises them as EVPN IP prefix routes (RT-5) at
once, then loses one of the two, changes its VPN RD, then is removed
from the tree in one commit (either daemon applying first) and added
again. Where an RD loses its last route, no router keeps the RD in its
VPN table (`show bgp ipv4 vpn json` names no RD without a route).

r2 is the EVPN observer and the VPN peer on one session: its EVPN table
holds RED's routes under RED's auto RD 10.0.0.1:4001, its VPN table under
RED's export RD 65000:11. Its log holds every EVPN and VPN NLRI it
receives (debug bgp updates in): a test counts the announcements and
withdrawals of one route by RD between two markers. A marker is one
commit of the tenant MARK (L3VNI 4009, on r1 only) that announces its
default route as RT-5 and gives the VPN route of its network a new
label; both seen at r2, the default route is withdrawn and seen gone: on
the one session, everything r1 sent before it is at r2, in both
families.

r1 has the VRFs RED (vxlan4001, SVI br4001, the subnet 10.10.1.0/24 on
red1) and MARK (vxlan4009, br4009). RED's BGP redistributes its connected
subnet and has the network 10.10.9.0/24 without a route of the RIB behind
it: two routes in each family.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_apply_order import deliver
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
RED_NET = "10.10.1.0"
EXTRA = "10.10.9.0"
RED_AUTO = "10.0.0.1:4001"
RED_VPN_RD = "65000:11"
MARK_L3VNI = 4009
MARK_NET = "10.10.90.0/24"
MARK_VPN_RD = "65000:19"
# the label of MARK's VPN export, one more at each marker
MARK_LABEL = [500]

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv4-vpn": {"admin-state": "enable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}


def rt5(net, plen=24):
    "The key of the RT-5 of net (prefixevpn_prefix2str(), lib/prefix.c)."
    return "[5]:[0]:[%d]:[%s]" % (plen, net)


# RED's routes: (RD, key) at r2's EVPN table and at its VPN table
RED_EVPN = [(RED_AUTO, rt5(RED_NET)), (RED_AUTO, rt5(EXTRA))]
RED_VPN = [(RED_VPN_RD, RED_NET + "/24"), (RED_VPN_RD, EXTRA + "/24")]


def as2_rd(number):
    return {"as2": {"administrator": 65000, "assigned-number": number}}


def vpn_export(rd_number, rt, label):
    "vpn-leaking of an export to VPN with the RD 65000:rd_number, RT 65000:rt, label."
    return {
        "export-to-vpn": True,
        "export-route-distinguisher": as2_rd(rd_number),
        "export-route-target": {"as2": [{"global-admin": 65000, "local-admin": rt}]},
        "export-label": label,
    }


def red_bgp(vpn=True, vpn_rd=11):
    """RED's BGP: its connected subnet, the network EXTRA and, with vpn, the
    export to VPN under 65000:vpn_rd with the route target 65000:111."""
    family = {
        "redistribute": [{"protocol": "connected"}],
        "network": [{"prefix": EXTRA + "/24"}],
    }
    if vpn:
        family["vpn-leaking"] = vpn_export(vpn_rd, 111, 101)
    return {
        "router-id": "10.10.1.1",
        "network-requires-rib-route": False,
        "address-family": {"ipv4-unicast": family},
    }


def tenant(name, l3vni, evpn, bgp):
    "The l3vpn name on the VRF name: its IP-VRF in dc with l3vni and evpn, its BGP."
    ipvrf = {"l3vni": l3vni}
    ipvrf.update(evpn)
    return {
        "name": name,
        "domain": [{"name": "dc", "evpn": ipvrf}],
        "frr-bgp:bgp": bgp,
    }


def red(type5=True, vpn=True, vpn_rd=11):
    """RED with its RT-5 (advertise enable, else disable) and its VPN export
    under 65000:vpn_rd, or not."""
    value = "enable" if type5 else "disable"
    return tenant(
        "RED",
        4001,
        {"ip-prefix-routes": {"ipv4": {"advertise": value}}},
        red_bgp(vpn, vpn_rd),
    )


def mark(on):
    """The tenant MARK: its default route on or off as RT-5, its network
    exported to VPN with the current marker label."""
    value = "enable" if on else "disable"
    bgp = {
        "router-id": "10.10.90.1",
        "network-requires-rib-route": False,
        "address-family": {
            "ipv4-unicast": {
                "network": [{"prefix": MARK_NET}],
                "vpn-leaking": vpn_export(19, 119, MARK_LABEL[0]),
            }
        },
    }
    return tenant(
        "MARK",
        MARK_L3VNI,
        {"ip-prefix-routes": {"ipv4": {"originate-default-route": value}}},
        bgp,
    )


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
    add_vrf(r1, "MARK", 90)
    add_l3vni(r1, 4001, "RED")
    add_l3vni(r1, MARK_L3VNI, "MARK")
    r1.cmd_raises("ip link add red1 type dummy")
    r1.cmd_raises("ip link set red1 master RED")
    r1.cmd_raises("ip addr add 10.10.1.1/24 dev red1")
    r1.cmd_raises("ip link set red1 up")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_vpn/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf_vpn/r2/frr.conf"), extra_daemons=[("bgpd", "--model")]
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
    object (no output, "% bgpd unavailable"): no answer is no empty table,
    a check that reads None fails."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def evpn_keys(router, rd):
    """The RT-5 keys under rd in router's EVPN table, sorted; None where bgpd
    did not answer (the table's answer counts its prefixes, numPrefix)."""
    out = vtysh_json(router, "show bgp l2vpn evpn route type prefix json")
    if out is None or "numPrefix" not in out:
        return None
    entry = out.get(rd)
    if not isinstance(entry, dict):
        return []
    return sorted(p for p in entry if p.startswith("[5]"))


def vpn_table(router):
    """{RD: {prefix: paths}} of router's IPv4 VPN table; None where bgpd did
    not answer. MARK's VPN route is in r1's and r2's table from the first
    test on: a reply without it (a failed show, the {} of a hidden
    instance) is no answer, not a table without RED."""
    out = vtysh_json(router, "show bgp ipv4 vpn json")
    if out is None:
        return None
    routes = out.get("routes")
    table = routes.get("routeDistinguishers") if isinstance(routes, dict) else None
    if not isinstance(table, dict) or MARK_NET not in table.get(MARK_VPN_RD, {}):
        return None
    return table


def evpn_at_r2(tgen, routes, present=True):
    "A check: r2's EVPN table has each (RD, key) of routes, or none of them."

    def check():
        missing = []
        for rd, key in routes:
            keys = evpn_keys(tgen.gears["r2"], rd)
            if keys is None:
                return "r2 did not answer"
            if (key in keys) != present:
                missing.append((rd, key))
        if not missing:
            return None
        return "r2's EVPN table %s %s" % ("lacks" if present else "has", missing)

    return check


def vpn_at_r2(tgen, routes, present=True):
    "A check: r2's VPN table has each (RD, prefix) of routes, or none of them."

    def check():
        table = vpn_table(tgen.gears["r2"])
        if table is None:
            return "r2 did not answer"
        wrong = [
            (rd, prefix)
            for rd, prefix in routes
            if (prefix in table.get(rd, {})) != present
        ]
        if not wrong:
            return None
        return "r2's VPN table %s %s" % ("lacks" if present else "has", wrong)

    return check


def red_at_r2(tgen, type5, vpn):
    "A check: r2 holds RED's RT-5 routes (type5) and its VPN routes (vpn), or none of each."
    checks = (evpn_at_r2(tgen, RED_EVPN, type5), vpn_at_r2(tgen, RED_VPN, vpn))

    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def no_rd(tgen, rd):
    """A check: neither r1's nor r2's VPN table names rd (an RD whose last
    route is gone is no part of the table)."""

    def check():
        for name in ("r1", "r2"):
            table = vpn_table(tgen.gears[name])
            if table is None:
                return "%s gave no VPN table with MARK's route" % name
            if rd in table:
                return "%s's VPN table names %s: %s" % (name, rd, table[rd])
        return None

    return check


MEMTYPES = ("BGP table", "BGP node")


def memory_counts(router):
    """How many objects of the memory types "BGP table" and "BGP node"
    router's bgpd holds (show memory bgpd json: {"bgpd": {"bgpd": [...],
    "libfrr": [...]}}, the daemon, then its memory groups); None where bgpd
    did not answer with both (bgpd always holds tables and nodes)."""
    memory = vtysh_json(router, "show memory bgpd json")
    groups = (memory or {}).get("bgpd")
    memtypes = groups.get("bgpd") if isinstance(groups, dict) else None
    if not isinstance(memtypes, list):
        return None
    counts = {}
    for memtype in memtypes:
        if isinstance(memtype, dict) and memtype.get("name") in MEMTYPES:
            counts[memtype["name"]] = memtype.get("currentAllocations")
    if sorted(counts) != sorted(MEMTYPES) or not all(counts.values()):
        return None
    return counts


def all_counts(tgen):
    """memory_counts() of r1 and r2; None where one of them did not answer
    with both counts or with MARK's VPN route (vpn_table()): the counts are
    of the state every test starts from, MARK and the session up."""
    counts = {}
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        counts[name] = memory_counts(router)
        if counts[name] is None or vpn_table(router) is None:
            return None
    return counts


def settled_counts(tgen):
    """all_counts() once three reads in a row, a second apart, agree: the
    tables and nodes that a change made or freed are counted."""
    reads = []

    def check():
        reads.append(all_counts(tgen))
        last = reads[-3:]
        if len(last) == 3 and last[0] == last[1] == last[2]:
            if last[0] is not None:
                return None
        return "the counts move: %s" % last

    expect(check, "bgpd's tables and nodes do not settle")
    return reads[-1]


def counts_are(tgen, want):
    """A check: r1's and r2's bgpd hold as many BGP tables and BGP nodes as
    want. Exact: only bgp_table_init() allocates a "BGP table" and only
    bgp_node_get() a "BGP node", so the counts move only with the tables
    and destinations of the instances, the RDs and the routes, and every
    other route of both routers is the same in both states (MARK with its
    default route off, the instance and the session)."""

    def check():
        got = all_counts(tgen)
        if got is None:
            return "r1 or r2 did not answer with both counts and MARK's VPN route"
        return None if got == want else "bgpd holds %s, not %s" % (got, want)

    return check


def red_view(tgen):
    """What r2 holds of RED's routes: per (RD, key) of its RT-5 routes the
    next hops and the extended communities (route targets, Router's MAC)
    of each path, per (RD, prefix) of its VPN routes the extended
    communities and the labels of each path."""
    r2 = tgen.gears["r2"]
    view = {}
    evpn = vtysh_json(r2, "show bgp l2vpn evpn route detail type prefix json") or {}
    for rd, key in RED_EVPN:
        entry = evpn.get(rd)
        route = entry.get(key) if isinstance(entry, dict) else None
        paths = route.get("paths", []) if isinstance(route, dict) else []
        view["%s %s" % (rd, key)] = sorted(
            (
                sorted(n.get("ip") for n in path.get("nexthops", [])),
                path.get("extendedCommunity", {}).get("string", ""),
            )
            for group in paths
            for path in group
        )
    for rd, prefix in RED_VPN:
        out = vtysh_json(r2, "show bgp ipv4 vpn rd %s %s json" % (rd, prefix)) or {}
        view["%s %s" % (rd, prefix)] = sorted(
            (
                path.get("extendedCommunity", {}).get("string", ""),
                path.get("remoteLabels"),
            )
            for path in out.get(rd, {}).get("paths", [])
        )
    return view


def red_view_is(tgen, want):
    "A check: red_view() is want."

    def check():
        got = red_view(tgen)
        return None if got == want else "r2 holds of RED %s, not %s" % (got, want)

    return check


# what r2 holds of RED live, before any test removes something of it
LIVE = {}

# the tables and nodes of r1's and r2's bgpd before RED existed
BEFORE = {}

# how many times RED is added and removed again after its first removal
CHURN = 3


def vrf_l3vni(r1, vrf, want):
    "A check: bgpd runs the instance of vrf with the L3VNI want (None: no instance)."

    def check():
        # all instances: the reply names MARK's, so an answer is told from
        # none (the reply for one instance that is not there is {})
        out = vtysh_json(r1, "show bgp vrfs json")
        vrfs = (out or {}).get("vrfs")
        if not isinstance(vrfs, dict) or "MARK" not in vrfs:
            return "bgpd did not answer with its instances: %s" % out
        entry = vrfs.get(vrf)
        got = entry.get("l3vni") if isinstance(entry, dict) else None
        return None if got == want else "instance of %s: l3vni %s" % (vrf, got)

    return check


def nothing_of_red_at_r1(r1):
    """A check: r1 holds nothing of RED: no instance (show bgp vrf all), no
    route under RED's RDs and none of RED's prefixes under any RD in its
    VPN and EVPN tables, no VNI 4001 and no VNI of the VRF RED in zebra."""

    def check():
        instances = vtysh_json(r1, "show bgp vrf all json")
        if instances is None or "MARK" not in instances or "RED" in instances:
            return "bgpd's instances: %s" % sorted(instances or {})
        table = vpn_table(r1)
        if table is None:
            return "r1 gave no VPN table with MARK's route"
        for rd, prefixes in table.items():
            left = [p for p in prefixes if p in (RED_NET + "/24", EXTRA + "/24")]
            if rd == RED_VPN_RD or left:
                return "r1's VPN table under %s: %s" % (rd, sorted(prefixes))
        evpn = vtysh_json(r1, "show bgp l2vpn evpn route type prefix json")
        if evpn is None or "numPrefix" not in evpn:
            return "r1 did not answer for its EVPN table"
        for rd, entry in evpn.items():
            if not isinstance(entry, dict):
                continue
            left = [k for k in entry if k in (rt5(RED_NET), rt5(EXTRA))]
            if rd == RED_AUTO or left:
                return "r1's EVPN table under %s: %s" % (rd, sorted(entry))
        vnis = vtysh_json(r1, "show evpn vni json")
        if vnis is None or str(MARK_L3VNI) not in vnis:
            return "zebra did not answer with MARK's VNI: %s" % vnis
        for vni, entry in vnis.items():
            if vni == "4001" or (
                isinstance(entry, dict) and entry.get("tenantVrf") == "RED"
            ):
                return "zebra's VNI %s: %s" % (vni, entry)
        return None

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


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


def marker_at_r2(tgen):
    """Whether MARK's default route is at r2 under MARK's auto RD (r1's
    router-id:4009); None where r2 did not answer."""
    keys = evpn_keys(tgen.gears["r2"], "10.0.0.1:%d" % MARK_L3VNI)
    if keys is None:
        return None
    return rt5("0.0.0.0", 0) in keys


def mark_label_at_r2(tgen):
    "A check: MARK's VPN route at r2 has the current marker label."

    def check():
        out = vtysh_json(
            tgen.gears["r2"],
            "show bgp ipv4 vpn rd %s %s json" % (MARK_VPN_RD, MARK_NET),
        )
        paths = (out or {}).get(MARK_VPN_RD, {}).get("paths", [])
        labels = [path.get("remoteLabels") for path in paths]
        if labels == [[MARK_LABEL[0]]]:
            return None
        return "MARK's VPN route at r2 with the labels %s, not %s" % (
            labels,
            MARK_LABEL[0],
        )

    return check


def marker(tgen):
    """One commit: MARK's default route announced and its VPN route with a
    new label; both seen at r2; the default route withdrawn and seen gone:
    what r1 sent before is at r2 in both families (one session, in order)."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_session(tgen), "no session before the marker", count=90)
    MARK_LABEL[0] += 1
    edit_ok(r1, "merge", ROOT, {MODULE: {"l3vpn": [mark(True)]}})
    expect(
        lambda: None if marker_at_r2(tgen) is True else "no marker",
        "the EVPN marker did not reach r2",
        count=90,
    )
    expect(mark_label_at_r2(tgen), "the VPN marker did not reach r2", count=90)
    edit_ok(r1, "merge", ROOT, {MODULE: {"l3vpn": [mark(False)]}})
    expect(
        lambda: None if marker_at_r2(tgen) is False else "marker at r2 or no answer",
        "the marker stays at r2",
        count=90,
    )


def sessions_up(tgen):
    "How many times r2's session to r1 came up so far."
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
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
    without r1 having sent anything."""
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
    return log_since(tgen.gears["r2"], length)


def nlri_counts(lines, rd, key):
    """The announcements and withdrawals of the route key under rd in lines
    (bgp_debug_rdpfxpath2str(): "rcvd RD <rd> <prefix> ...", a withdrawal
    "rcvd UPDATE about RD <rd> <prefix> ... -- withdrawn"), EVPN and VPN
    alike."""
    text = "RD %s %s " % (rd, key)
    announced = sum(1 for line in lines if ("rcvd " + text) in line)
    withdrawn = sum(
        1
        for line in lines
        if ("rcvd UPDATE about " + text) in line and "-- withdrawn" in line
    )
    return announced, withdrawn


def counted(lines, routes, want):
    "r2 received each (RD, key) of routes want times, (announced, withdrawn)."
    for rd, key in routes:
        got = nlri_counts(lines, rd, key)
        assert (
            got == want
        ), "r2 received %s %s %s times (announced, withdrawn), not %s" % (
            key,
            rd,
            got,
            want,
        )


def announced_anywhere(lines, keys):
    "The lines of lines that announce one of keys under any RD."
    return [
        line
        for line in lines
        if "rcvd RD " in line and any((" %s " % key) in line for key in keys)
    ]


#
# the tests
#


def test_base_instance_and_tenants(tgen):
    """MARK alone first: the tables and nodes of r1's and r2's bgpd before
    RED exists. Then RED with its RT-5 and its VPN export: r2 holds RED's
    two routes in each family and MARK's VPN route."""
    r1 = tgen.gears["r1"]
    expect(lambda: backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    put(r1, services())
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(mark_label_at_r2(tgen), "MARK's VPN route at r2", count=90)
    BEFORE.update(settled_counts(tgen))
    put(r1, services(red()))
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(red_at_r2(tgen, True, True), "RED at r2", count=90)
    expect(mark_label_at_r2(tgen), "MARK's VPN route at r2", count=90)

    def whole():
        view = red_view(tgen)
        for rd, key in RED_EVPN:
            paths = view["%s %s" % (rd, key)]
            ecoms = paths[0][1].split() if len(paths) == 1 else []
            if "RT:65000:4001" not in ecoms or not any(
                c.startswith("Rmac:") for c in ecoms
            ):
                return "RT-5 %s %s at r2: %s" % (rd, key, paths)
        for rd, prefix in RED_VPN:
            paths = view["%s %s" % (rd, prefix)]
            if (
                len(paths) != 1
                or "RT:65000:111" not in paths[0][0].split()
                or paths[0][1] != [101]
            ):
                return "VPN %s %s at r2: %s" % (rd, prefix, paths)
        return None

    expect(whole, "RED's routes at r2")
    LIVE["red"] = red_view(tgen)


def test_vpn_export_removed_type5_stays(tgen):
    """RED's VPN export removed in one commit: each of RED's VPN routes is
    withdrawn once at r2, nothing of RED moves in EVPN; added again: both
    families at r2."""
    r1 = tgen.gears["r1"]
    at = stream_start(tgen)
    put(r1, services(red(vpn=False)))
    expect(red_at_r2(tgen, True, False), "RED without its VPN export")
    expect(no_rd(tgen, RED_VPN_RD), "RED's VPN RD without a route")
    lines = stream_end(tgen, at)
    counted(lines, RED_VPN, (0, 1))
    counted(lines, RED_EVPN, (0, 0))
    put(r1, services(red()))
    expect(red_view_is(tgen, LIVE["red"]), "RED's VPN export again")


def test_type5_off_vpn_export_stays(tgen):
    """RED's advertise disable in one commit: each of RED's RT-5 routes is
    withdrawn once at r2, nothing of RED moves in VPN; enable again: both
    families at r2."""
    r1 = tgen.gears["r1"]
    at = stream_start(tgen)
    put(r1, services(red(type5=False)))
    expect(red_at_r2(tgen, False, True), "RED without its RT-5")
    lines = stream_end(tgen, at)
    counted(lines, RED_EVPN, (0, 1))
    counted(lines, RED_VPN, (0, 0))
    put(r1, services(red()))
    expect(red_view_is(tgen, LIVE["red"]), "RED's RT-5 again")


def test_vpn_rd_changed(tgen):
    """RED's VPN RD 65000:11 changed to 65000:12 in one commit: each VPN
    route is withdrawn once under the old RD and announced once under the
    new, nothing of RED moves in EVPN, and the old RD is gone from r1's and
    r2's VPN table. Back to 65000:11: the same the other way round. The
    closing marker is a commit of another tenant: r1 sends RED's routes
    under the new RD no second time there."""
    r1 = tgen.gears["r1"]
    new_rd = "65000:12"
    new_vpn = [(new_rd, prefix) for _, prefix in RED_VPN]
    for old, new, old_routes, new_routes, tree in (
        (RED_VPN_RD, new_rd, RED_VPN, new_vpn, red(vpn_rd=12)),
        (new_rd, RED_VPN_RD, new_vpn, RED_VPN, red()),
    ):
        at = stream_start(tgen)
        put(r1, services(tree))
        expect(vpn_at_r2(tgen, new_routes), "RED's VPN routes under %s" % new)
        expect(vpn_at_r2(tgen, old_routes, False), "RED's VPN routes under %s" % old)
        expect(no_rd(tgen, old), "the RD %s without a route" % old)
        lines = stream_end(tgen, at)
        counted(lines, old_routes, (0, 1))
        counted(lines, new_routes, (1, 0))
        counted(lines, RED_EVPN, (0, 0))
    expect(red_view_is(tgen, LIVE["red"]), "RED back under 65000:11")


@pytest.mark.parametrize("order", [("bgpd", "zebra"), ("zebra", "bgpd")])
def test_tenant_removed_in_one_commit(tgen, order):
    """RED removed from the tree in one commit, either daemon applying
    first: each of RED's routes is withdrawn once at r2 in EVPN and once in
    VPN, none of RED's prefixes is announced in between, r1 holds nothing of
    RED. RED added again: both families at r2 as before, its L3VNI in bgpd."""
    r1 = tgen.gears["r1"]
    # RED as live, whatever a case before ended with: what that case left
    # is its own failure
    put(r1, services(red()))
    expect(red_view_is(tgen, LIVE["red"]), "RED at r2 before", count=90)
    at = stream_start(tgen)
    with deliver(r1, list(order), [("replace", ROOT, with_base(services(), BASE))]):
        pass
    expect(red_at_r2(tgen, False, False), "RED stays at r2")
    expect(nothing_of_red_at_r1(r1), "RED stays in r1")
    expect(no_rd(tgen, RED_VPN_RD), "RED's VPN RD without a route")
    expect(vrf_l3vni(r1, "RED", None), "RED's instance stays")
    lines = stream_end(tgen, at)
    counted(lines, RED_EVPN, (0, 1))
    counted(lines, RED_VPN, (0, 1))
    keys = [key for _, key in RED_EVPN + RED_VPN]
    stray = announced_anywhere(lines, keys)
    assert not stray, "r2 received RED's routes announced: %s" % stray

    put(r1, services(red()))
    expect(vrf_l3vni(r1, "RED", 4001), "RED's L3VNI back", count=90)
    expect(red_view_is(tgen, LIVE["red"]), "RED back at r2", count=90)


def test_tenant_removed_tables_released(tgen):
    """RED removed: r1's and r2's bgpd hold as many BGP tables and BGP nodes
    as before RED existed (no table of an RD of RED stays in the VPN and
    EVPN tables, nor anything of RED's instance). Then RED added and removed
    CHURN times, under another VPN RD each time: the counts are the same
    after each removal, they do not grow with the RDs RED had. RED stays
    removed."""
    r1 = tgen.gears["r1"]
    assert BEFORE, "no counts from before RED existed"
    expect(red_view_is(tgen, LIVE["red"]), "RED at r2 before", count=90)
    for number in [11] + [20 + i for i in range(CHURN)]:
        rd = "65000:%d" % number
        if number != 11:
            put(r1, services(red(vpn_rd=number)))
            routes = [(rd, prefix) for _, prefix in RED_VPN]
            expect(vpn_at_r2(tgen, routes), "RED's VPN routes under %s" % rd)
            expect(evpn_at_r2(tgen, RED_EVPN), "RED's RT-5 routes", count=90)
        put(r1, services())
        expect(red_at_r2(tgen, False, False), "RED stays at r2")
        expect(nothing_of_red_at_r1(r1), "RED stays in r1")
        expect(no_rd(tgen, rd), "RED's VPN RD %s without a route" % rd)
        expect(
            counts_are(tgen, BEFORE),
            "the tables and nodes after RED under %s removed" % rd,
            count=90,
        )


def rib_counts(router, family):
    """(prefixes, paths) of router's table of family ("ipv4Vpn" or
    "l2VpnEvpn") as its route show counts them; None where bgpd did not
    answer."""
    if family == "ipv4Vpn":
        table = vpn_table(router)
        if table is None:
            return None
        prefixes = [paths for rd in table.values() for paths in rd.values()]
        return (len(prefixes), sum(len(paths) for paths in prefixes))
    out = vtysh_json(router, "show bgp l2vpn evpn route json")
    if out is None or "numPrefix" not in out or "numPaths" not in out:
        return None
    return (out["numPrefix"], out["numPaths"])


def statistics_read(router):
    """A check: router's bgpd answers "show bgp statistics-all json" with the
    statistics of the default instance's IPv4 VPN and EVPN table, each a
    walk of every RD's table: its totalPrefixes and totalAdvertisements are
    the prefixes and paths the route show of the table counts, and the
    table is not empty."""

    def check():
        out = vtysh_json(router, "show bgp statistics-all json")
        if out is None:
            return "%s did not answer" % router.name
        for family in ("ipv4Vpn", "l2VpnEvpn"):
            stats = out.get(family)
            if not (
                isinstance(stats, list)
                and stats
                and isinstance(stats[0], dict)
                and stats[0].get("instance") == "VRF default"
            ):
                return "%s's statistics of %s: %s" % (router.name, family, stats)
            got = (stats[0].get("totalPrefixes"), stats[0].get("totalAdvertisements"))
            want = rib_counts(router, family)
            if want is None:
                return "%s did not show its %s table" % (router.name, family)
            if not want[0]:
                return "%s's %s table is empty" % (router.name, family)
            if got != want:
                return "%s's statistics of %s count %s, its table %s" % (
                    router.name,
                    family,
                    got,
                    want,
                )
        return None

    return check


def test_statistics_hold_no_rd(tgen):
    """RED added, the statistics of every table read at r1 and r2 while
    RED's RDs hold its routes, RED removed: r1's and r2's bgpd hold as many
    BGP tables and BGP nodes as before RED existed (a statistics read keeps
    no destination of an RD's table, so the RD goes with its last route)."""
    r1 = tgen.gears["r1"]
    assert BEFORE, "no counts from before RED existed"
    put(r1, services(red()))
    expect(red_view_is(tgen, LIVE["red"]), "RED at r2", count=90)
    for name in ("r1", "r2"):
        expect(statistics_read(tgen.gears[name]), "the statistics at %s" % name)
    put(r1, services())
    expect(red_at_r2(tgen, False, False), "RED stays at r2")
    expect(nothing_of_red_at_r1(r1), "RED stays in r1")
    expect(no_rd(tgen, RED_VPN_RD), "RED's VPN RD without a route")
    expect(
        counts_are(tgen, BEFORE),
        "the tables and nodes after the statistics read and RED removed",
        count=90,
    )


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
