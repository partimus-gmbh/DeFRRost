#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The export route-map of the IP prefix routes of a model bgpd's IP-VRF
(r1: zebra, mgmtd, bgpd --model): ip-prefix-routes/<family>/export-route-map.

r2 is a VTEP, the observer: r1's RT-5 routes are read in r2's EVPN table
under r1's RD of RED (10.0.0.1:4001). r1's VRF RED (L3VNI 4001) has the
connected subnets 10.10.1.0/24, 10.10.3.0/24, 2001:db8:1::/64 and
2001:db8:3::/64, redistributed into its BGP.

Each state of the leaf: unset, a map that denies a prefix, another map,
the map removed, an edit of the bound map's list and of its entry, a set
clause, one that makes a community kept across exports again, both families, with and without gateway-ip, and the refusals (a
map that does not exist, the delete of a bound map, the leaf without
advertise).

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, native_edit_ok, native_edit_refused
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
ROOTS = [ROOT, RMAP, FILTER]
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
RD = "10.0.0.1:4001"
NET1, NET3 = "10.10.1.0", "10.10.3.0"
NET6_1, NET6_3 = "2001:db8:1::", "2001:db8:3::"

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

# RED's BGP: its connected subnets of both families as routes of the VRF
REDISTRIBUTE = {
    "address-family": {
        family: {"redistribute": [{"protocol": "connected"}]}
        for family in ("ipv4-unicast", "ipv6-unicast")
    }
}


def family(v4=None, v6=None):
    """ip-prefix-routes with advertise enable in each family whose extra
    leaves are given (a dict, {} for advertise alone, None: no family)."""
    out = {}
    for name, extra in (("ipv4", v4), ("ipv6", v6)):
        if extra is not None:
            out[name] = {"advertise": "enable"}
            out[name].update(extra)
    return {"ip-prefix-routes": out}


def red(evpn):
    "The services: the domain dc and the tenant RED with the IP-VRF evpn."
    ipvrf = {"l3vni": 4001}
    ipvrf.update(evpn)
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
            "l3vpn": [
                {
                    "name": "RED",
                    "domain": [{"name": "dc", "evpn": ipvrf}],
                    "frr-bgp:bgp": REDISTRIBUTE,
                }
            ],
        }
    }


def deny_map(name, plist, kind="ipv4", sets=None):
    """The route-map name: entry 10 denies what the prefix-list plist of
    kind matches, entry 20 permits the rest with the set clauses sets."""
    condition = {
        "condition": "frr-route-map:%s-prefix-list" % kind,
        "rmap-match-condition": {"list-name": plist},
    }
    permit = {"sequence": 20, "action": "permit"}
    if sets:
        permit["set-action"] = sets
    return {
        "name": name,
        "entry": [
            {"sequence": 10, "action": "deny", "match-condition": [condition]},
            permit,
        ],
    }


def prefix_list(name, prefix, kind="ipv4"):
    entry = {"sequence": 5, "action": "permit", "%s-prefix" % kind: prefix}
    return {"type": kind, "name": name, "entry": [entry]}


LOCAL_PREF_200 = [
    {
        "action": "frr-bgp-route-map:set-local-preference",
        "rmap-set-action": {"frr-bgp-route-map:local-pref": "200"},
    }
]

COMMUNITY = "65000:7"
SET_COMMUNITY = [
    {
        "action": "frr-bgp-route-map:set-community",
        "rmap-set-action": {"frr-bgp-route-map:community-string": COMMUNITY},
    }
]

POLICY = {
    "frr-filter:lib": {
        "prefix-list": [
            prefix_list("P1", "10.10.1.0/24"),
            prefix_list("P3", "10.10.3.0/24"),
            prefix_list("P6", "2001:db8:3::/64", "ipv6"),
        ]
    },
    "frr-route-map:lib": {
        "route-map": [
            deny_map("DENY3", "P3"),
            deny_map("DENY1", "P1"),
            deny_map("DENY6", "P6", "ipv6"),
            deny_map("PREF", "P3", sets=LOCAL_PREF_200),
            deny_map("COMM", "P3", sets=SET_COMMUNITY),
        ]
    },
}


def map_xpath(name):
    return RMAP + "/route-map[name='%s']" % name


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


def add_subnet(router, name, vrf, *addresses):
    "A dummy device name in vrf with addresses: connected subnets of the VRF."
    router.cmd_raises("ip link add %s type dummy" % name)
    router.cmd_raises("ip link set %s master %s" % (name, vrf))
    for address in addresses:
        nodad = " nodad" if ":" in address else ""
        router.cmd_raises("ip addr add %s dev %s%s" % (address, name, nodad))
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
    add_subnet(r1, "red1", "RED", "10.10.1.1/24", "2001:db8:1::1/64")
    add_subnet(r1, "red3", "RED", "10.10.3.1/24", "2001:db8:3::1/64")
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "ipvrf/%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def rt5_paths(tgen):
    """r1's RT-5 routes of RED at r2: {net: [path, ...]} under r1's RD,
    the net as it stands in the route's prefix ("10.10.1.0")."""
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type prefix json", isjson=True
    )
    routes = {}
    entry = out.get(RD)
    if not isinstance(entry, dict):
        return routes
    for prefix, route in entry.items():
        if not prefix.startswith("[5]"):
            continue
        net = prefix.split("]:[")[-1].rstrip("]")
        routes[net] = [path for paths in route["paths"] for path in paths]
    return routes


def nets_at_r2(tgen, want):
    "A check: r1's RT-5 routes of RED at r2 are of exactly the nets want."

    def check():
        got = sorted(rt5_paths(tgen))
        return None if got == sorted(want) else "RT-5 of RED at r2: %s" % got

    return check


def local_pref_at_r2(tgen, net, want, present=True):
    """A check: r1's RT-5 of net at r2 carries the local preference want
    (present False: one path, without it)."""

    def check():
        paths = rt5_paths(tgen).get(net, [])
        got = [path.get("locPrf") for path in paths]
        if len(got) == 1 and (got[0] == want) == present:
            return None
        return "RT-5 of %s: local preference %s" % (net, got)

    return check


def community_at_r2(tgen, net, want):
    "A check: r1's RT-5 of net at r2 carries the communities want, a string."

    def check():
        out = tgen.gears["r2"].vtysh_cmd(
            "show bgp l2vpn evpn route rd %s json" % RD, isjson=True
        )
        route = out.get(RD, {}).get("[5]:[0]:[24]:[%s]" % net, {})
        got = [
            path.get("community", {}).get("string")
            for paths in route.get("paths", [])
            for path in (paths if isinstance(paths, list) else [paths])
        ]
        return None if got == [want] else "RT-5 of %s: communities %s" % (net, got)

    return check


def state_has(r1, line, present=True):
    "A check: bgpd's state text has line (stripped), or not."

    def check():
        lines = [l.strip() for l in r1.vtysh_cmd("show bgp state-text").splitlines()]
        has = line in lines
        return None if has == present else "state text, %r: %s" % (line, has)

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def put(r1, tree):
    "The services tree becomes tree, beside the BGP of l3vpn default."
    edit_ok(r1, "replace", ROOT, with_base(tree, BASE))


ALL = [NET1, NET3, NET6_1, NET6_3]


#
# the tests
#


def test_base_instance_policy_and_session(tgen):
    r1 = tgen.gears["r1"]
    expect(lambda: check_backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    native_edit_ok(r1, "merge", "/", POLICY)
    expect(lambda: check_session(tgen), "no session")


def test_no_map(tgen):
    "Without the leaf every route of both families goes out."
    r1 = tgen.gears["r1"]
    put(r1, red(family(v4={}, v6={})))
    expect(nets_at_r2(tgen, ALL), "no map")
    expect(state_has(r1, "advertise ipv4 unicast"), "advertise without a map")


def test_map_denies_a_prefix(tgen):
    "A map that denies 10.10.3.0/24: the route goes, the others stay."
    r1 = tgen.gears["r1"]
    put(r1, red(family(v4={"export-route-map": "DENY3"}, v6={})))
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "DENY3")
    expect(state_has(r1, "advertise ipv4 unicast route-map DENY3"), "map in bgpd")


def test_map_changed(tgen):
    "Another map in its place: the routes follow the new map."
    r1 = tgen.gears["r1"]
    put(r1, red(family(v4={"export-route-map": "DENY1"}, v6={})))
    expect(nets_at_r2(tgen, [NET3, NET6_1, NET6_3]), "DENY1")
    expect(state_has(r1, "advertise ipv4 unicast route-map DENY1"), "new map in bgpd")


def test_map_edits(tgen):
    """An edit of the bound map's prefix-list and of its entry reaches the
    advertised routes."""
    r1 = tgen.gears["r1"]
    native_edit_ok(
        r1,
        "merge",
        "/",
        {"frr-filter:lib": {"prefix-list": [prefix_list("P1", "10.10.3.0/24")]}},
    )
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "P1 edited to 10.10.3.0/24")
    native_edit_ok(
        r1,
        "merge",
        "/",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {"name": "DENY1", "entry": [{"sequence": 10, "action": "permit"}]}
                ]
            }
        },
    )
    expect(nets_at_r2(tgen, ALL), "DENY1 entry 10 permits")
    native_edit_ok(
        r1,
        "merge",
        "/",
        {
            "frr-filter:lib": {"prefix-list": [prefix_list("P1", "10.10.1.0/24")]},
            "frr-route-map:lib": {
                "route-map": [
                    {"name": "DENY1", "entry": [{"sequence": 10, "action": "deny"}]}
                ]
            },
        },
    )
    expect(nets_at_r2(tgen, [NET3, NET6_1, NET6_3]), "DENY1 back")


def test_map_removed(tgen):
    "The leaf removed: every route goes out again."
    r1 = tgen.gears["r1"]
    put(r1, red(family(v4={}, v6={})))
    expect(nets_at_r2(tgen, ALL), "map removed")
    expect(state_has(r1, "advertise ipv4 unicast"), "no map in bgpd")


def test_set_clause(tgen):
    "The map's set clause shapes the IP prefix route: local preference 200."
    r1 = tgen.gears["r1"]
    put(r1, red(family(v4={"export-route-map": "PREF"}, v6={})))
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "PREF")
    expect(local_pref_at_r2(tgen, NET1, 200), "set local-preference")
    expect(local_pref_at_r2(tgen, NET6_1, 200, False), "the other family has no map")


def test_set_clause_kept_across_exports(tgen):
    """A set clause that makes an attribute member, the community: the
    route carries it, and the exports again with the same result (an
    entry added to the bound map and removed) keep it."""
    r1 = tgen.gears["r1"]
    put(r1, red(family(v4={"export-route-map": "COMM"}, v6={})))
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "COMM")
    expect(community_at_r2(tgen, NET1, COMMUNITY), "set community")
    entry = {"name": "COMM", "entry": [{"sequence": 30, "action": "permit"}]}
    native_edit_ok(r1, "merge", "/", {"frr-route-map:lib": {"route-map": [entry]}})
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "COMM with entry 30")
    expect(community_at_r2(tgen, NET1, COMMUNITY), "community with entry 30")
    native_edit_ok(r1, "remove", map_xpath("COMM") + "/entry[sequence='30']")
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "COMM without entry 30")
    expect(community_at_r2(tgen, NET1, COMMUNITY), "community without entry 30")


def test_both_families(tgen):
    "A map in each family, each applied to its own family only."
    r1 = tgen.gears["r1"]
    put(
        r1,
        red(family(v4={"export-route-map": "DENY3"}, v6={"export-route-map": "DENY6"})),
    )
    expect(nets_at_r2(tgen, [NET1, NET6_1]), "DENY3 and DENY6")
    expect(state_has(r1, "advertise ipv6 unicast route-map DENY6"), "ipv6 map in bgpd")
    put(r1, red(family(v4={"export-route-map": "DENY3"}, v6={})))
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "ipv6 map removed")


def test_gateway_ip(tgen):
    "gateway-ip with the map, the map with gateway-ip removed, and back."
    r1 = tgen.gears["r1"]
    put(
        r1, red(family(v4={"export-route-map": "DENY3", "gateway-ip": "enable"}, v6={}))
    )
    expect(
        state_has(r1, "advertise ipv4 unicast gateway-ip route-map DENY3"),
        "gateway-ip with the map",
    )
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "gateway-ip with DENY3")
    put(
        r1, red(family(v4={"export-route-map": "DENY1", "gateway-ip": "enable"}, v6={}))
    )
    expect(nets_at_r2(tgen, [NET3, NET6_1, NET6_3]), "gateway-ip with DENY1")
    put(r1, red(family(v4={"gateway-ip": "enable"}, v6={})))
    expect(state_has(r1, "advertise ipv4 unicast gateway-ip"), "gateway-ip, no map")
    expect(nets_at_r2(tgen, ALL), "gateway-ip without a map")
    put(r1, red(family(v4={"export-route-map": "DENY3"}, v6={})))
    expect(
        state_has(r1, "advertise ipv4 unicast route-map DENY3"), "map, no gateway-ip"
    )
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "DENY3 without gateway-ip")


def test_advertise_off_with_the_map(tgen):
    "advertise disable takes the routes away; enable with the map brings them back."
    r1 = tgen.gears["r1"]
    put(r1, red(family(v6={})))
    expect(nets_at_r2(tgen, [NET6_1, NET6_3]), "ipv4 off")
    expect(state_has(r1, "advertise ipv4 unicast route-map DENY3", False), "map stays")
    put(r1, red(family(v4={"export-route-map": "DENY3"}, v6={})))
    expect(nets_at_r2(tgen, [NET1, NET6_1, NET6_3]), "ipv4 on with DENY3")


def test_missing_map_refused(tgen):
    "A map that is not in the tree is refused by mgmtd."
    r1 = tgen.gears["r1"]
    tree = with_base(red(family(v4={"export-route-map": "NONE"}, v6={})), BASE)
    native_edit_refused(
        r1,
        "replace",
        ROOT,
        tree,
        "NONE",
        ROOTS,
        nets_at_r2(tgen, [NET1, NET6_1, NET6_3]),
    )


def test_bound_map_delete_refused(tgen):
    "The map the leaf names cannot be deleted."
    r1 = tgen.gears["r1"]
    native_edit_refused(
        r1,
        "remove",
        map_xpath("DENY3"),
        None,
        "DENY3",
        ROOTS,
        nets_at_r2(tgen, [NET1, NET6_1, NET6_3]),
    )


def test_map_without_advertise_refused(tgen):
    "The leaf without advertise enable is refused."
    r1 = tgen.gears["r1"]
    tree = red(family(v6={}))
    tree[MODULE]["l3vpn"][0]["domain"][0]["evpn"]["ip-prefix-routes"]["ipv4"] = {
        "export-route-map": "DENY3"
    }
    native_edit_refused(
        r1,
        "replace",
        ROOT,
        with_base(tree, BASE),
        "write advertise enable in the family",
        ROOTS,
        nets_at_r2(tgen, [NET1, NET6_1, NET6_3]),
    )


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
