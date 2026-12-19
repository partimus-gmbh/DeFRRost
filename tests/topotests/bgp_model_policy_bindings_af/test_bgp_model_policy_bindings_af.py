#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policy bindings of the address families of an instance in bgpd
--model: each binding with its route-map in one commit, an edit of the map
alone, and the binding's removal, all applied inside the commit that
carries them, without a route-map timer and without a session reset.

r1 runs mgmtd, zebra and bgpd --model, r2 a model bgpd with IPv4 unicast
and IPv4 VPN to r1. r1 originates the networks N1 and N2 and the VPN
network VN of the RD 65000:7; r2 sends r1 A and B and the VPN network RV
of the RD 65000:8. The bindings of r1's neighbor r2 in IPv4 VPN act on
VN (export) and RV (import). The maps set a MED
(or, where a map decides, match a prefix-list): r2, r1's zebra or r1's
tenant shows what the map did.

r1 redistributes its connected routes, LO among them; the numbered
redistributions (an OSPF instance, a table) have no routes here and show
their route-map in what bgpd runs with. The tenant RED (VRF red) imports
the routes of the base instance (import-from-instance): RED's table shows
what the maps of the leaking did.

The route-maps are not owned by the MD-CLI: the edits that put a binding
and its map into one commit go through mgmtd's native frontend
(lib.mgmt_edit.native_edit_ok), as an edit of the root.
"""

import json

import pytest
from lib.mgmt_edit import (
    config_loads_ok,
    edits_ok,
    native_edit_ok,
    native_edit_refused,
    vrf_entry,
    VRF_LIST,
    vrf_xpath,
)
from lib.topogen import Topogen
from lib.vrf_types import typed
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1 = "192.0.2.1"
R2 = "192.0.2.2"
N1 = "10.1.1.0/24"
N2 = "10.1.2.0/24"
# the aggregate of N1 and N2
AGGREGATE = "10.1.0.0/16"
VN = "10.1.3.0/24"
RD = "65000:7"
# r2's VPN network
RV = "10.2.3.0/24"
RD2 = "65000:8"
# a connected route of r1
LO = "198.51.100.1/32"
A = "203.0.113.0/24"
B = "203.0.114.0/24"
# no path of the prefix is best
ABSENT = "absent"

RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
POLICY = "/frr-bgp-policy:bgp-policy"
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
UNICAST = BGP + "/address-family/ipv4-unicast"
ROOTS = [RMAP, FILTER, POLICY, BGP]

INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
    "ebgp-requires-policy": False,
    "network-requires-rib-route": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": R2,
            "remote-as": 65002,
            "address-family": {
                "ipv4-unicast": {"admin-state": "enable"},
                "ipv4-vpn": {"admin-state": "enable"},
            },
        }
    ],
    "address-family": {
        "ipv4-unicast": {"network": [{"prefix": N1}, {"prefix": N2}]},
        "ipv4-vpn": {
            "network": {
                "rd-as2": [
                    {
                        "administrator": 65000,
                        "assigned-number": 7,
                        "prefix": VN,
                        "label": 100,
                    }
                ]
            }
        },
    },
}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 with bgpd --model, on s1."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    # the VRF of the tenant RED, made after the start, which flushes addresses
    for cmd in (
        "ip link add red type vrf table 10",
        "ip link set red up",
        "ip link add red0 type dummy",
        "ip link set red0 master red",
        "ip link set red0 up",
        "ip addr replace 10.10.1.1/24 dev red0",
    ):
        tgen.gears["r1"].cmd_raises(cmd)
    yield tgen
    tgen.stop_topology()


# The policy objects, as JSON of their modules.


def metric_map(name, metric):
    "Route-map name: entry 10 permits all and sets the MED metric."
    entry = {
        "sequence": 10,
        "action": "permit",
        "set-action": [
            {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": metric}}
        ],
    }
    return {"frr-route-map:lib": {"route-map": [{"name": name, "entry": [entry]}]}}


def prefix_map(name, plist_name):
    "Route-map name: entry 10 permits what the IPv4 prefix-list plist_name matches."
    condition = {
        "condition": "frr-route-map:ipv4-prefix-list",
        "rmap-match-condition": {"list-name": plist_name},
    }
    entry = {"sequence": 10, "action": "permit", "match-condition": [condition]}
    return {"frr-route-map:lib": {"route-map": [{"name": name, "entry": [entry]}]}}


def prefix_lists(*pairs):
    "The IPv4 prefix-lists of pairs (name, the prefix it permits)."
    lists = [
        {
            "type": "ipv4",
            "name": name,
            "entry": [{"sequence": 5, "action": "permit", "ipv4-prefix": prefix}],
        }
        for name, prefix in pairs
    ]
    return {"frr-filter:lib": {"prefix-list": lists}}


def bgp(data):
    "data as the BGP of r1's vrf default."
    return {"frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": data}]}


def unicast(data):
    "data as r1's IPv4 unicast of the base instance."
    return bgp({"address-family": {"ipv4-unicast": data}})


def joined(*parts):
    "One tree of the JSON parts, whose modules differ."
    tree = {}
    for part in parts:
        for module, data in part.items():
            assert module not in tree, "%s twice" % module
            tree[module] = data
    return tree


def map_xpath(name):
    return RMAP + "/route-map[name='%s']" % name


# What the routers hold.


def best_metric(paths):
    "The MED of the best of paths (0: none), ABSENT where none is best."
    for path in paths:
        if path.get("bestpath") is True:
            return path.get("metric", 0)
    return ABSENT


def med(router, prefix, vrf=None):
    "The MED of router's best path of the IPv4 unicast prefix (of vrf)."
    where = "vrf %s " % vrf if vrf else ""
    out = json.loads(router.vtysh_cmd("show bgp %sipv4 unicast json" % where))
    assert "routes" in out, "no IPv4 unicast table in %s: %s" % (router.name, out)
    return best_metric(out["routes"].get(prefix, []))


def vpn_med(router, rd, prefix):
    "The MED of router's best path of the IPv4 VPN prefix of rd."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 vpn json"))
    assert "routes" in out, "no IPv4 VPN table in %s: %s" % (router.name, out)
    rds = out["routes"].get("routeDistinguishers", {})
    return best_metric(rds.get(rd, {}).get(prefix, []))


def is_(what, getter, want):
    "A check: getter() is want."

    def check():
        got = getter()
        return None if got == want else "%s is %s, not %s" % (what, got, want)

    return check


def med_is(router, prefix, want, vrf=None):
    return is_(
        "the MED of %s at %s %s" % (prefix, router.name, vrf or ""),
        lambda: med(router, prefix, vrf),
        want,
    )


def vpn_med_is(router, rd, prefix, want):
    return is_(
        "the MED of %s %s at %s" % (rd, prefix, router.name),
        lambda: vpn_med(router, rd, prefix),
        want,
    )


@retry(retry_timeout=30, retry_sleep=0.5)
def _all_hold(checks):
    for check in checks:
        result = check()
        if result is not None:
            return result
    return None


def all_hold(checks):
    "Every check passes, within the wait of a commit."
    result = _all_hold(checks)
    assert result is None, result


def established(r1):
    "The established transitions of r1's neighbor r2."
    out = json.loads(r1.vtysh_cmd("show bgp neighbors %s json" % R2))
    assert R2 in out, "r1 has no neighbor %s: %s" % (R2, out)
    return out[R2]["connectionsEstablished"]


def steps(tgen, commits):
    """The steps of a case: each commit (a callable that edits r1) with
    the checks that pass after it. r1's session to r2 is not reset in any
    step."""
    r1 = tgen.gears["r1"]
    before = established(r1)
    for commit, checks in commits:
        commit(r1)
        all_hold(checks)
    assert established(r1) == before, "the session was reset: %s, then %s" % (
        before,
        established(r1),
    )


def typed_on(router, data):
    """data with each vrf entry typed as its content asks, joined to the
    type the entry has on router."""
    data = dict(data)
    entries = []
    for entry in data.get(VRF_LIST, []):
        kind = vrf_entry(router, entry["name"]).get("type")
        entries.append(
            dict(entry, type=kind) if kind and "type" not in entry else entry
        )
    if entries:
        data[VRF_LIST] = entries
    return typed(data)


def merge(data):
    return lambda r1: native_edit_ok(r1, "merge", "/", typed_on(r1, data))


def remove(*xpaths):
    def commit(r1):
        for xpath in xpaths:
            native_edit_ok(r1, "remove", xpath)

    return commit


def type_edits(bgp):
    """The merge of the type vrf default's BGP bgp ({"frr-bgp:bgp": ...})
    asks, [] where it asks none."""
    entry = typed({VRF_LIST: [dict({"name": "default"}, **bgp)]})[VRF_LIST][0]
    if "type" not in entry:
        return []
    kind = {"name": "default", "type": entry["type"]}
    return [("merge", vrf_xpath("default"), {VRF_LIST: [kind]})]


def test_sessions(tgen):
    "r1's session comes up: r2 has r1's networks, r1 has r2's routes."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for name in ("r1", "r2"):
        config_loads_ok(tgen.gears[name])
    bgp = {"frr-bgp:bgp": INSTANCE}
    edits_ok(r1, [("replace", BGP, bgp)] + type_edits(bgp))
    all_hold(
        [
            med_is(r2, N1, 0),
            med_is(r2, N2, 0),
            vpn_med_is(r2, RD, VN, 0),
            vpn_med_is(r1, RD2, RV, 0),
            med_is(r1, A, 0),
            med_is(r1, B, 0),
        ]
    )


def test_network_route_map(tgen):
    """N1's route-map M and M in one commit: r2 has N1 with M's MED, N2
    without. An edit of M alone changes the MED, the removal of the
    binding takes it away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    binding = UNICAST + "/network[prefix='%s']/route-map" % N1
    steps(
        tgen,
        [
            (
                merge(
                    joined(
                        metric_map("M", 50),
                        unicast({"network": [{"prefix": N1, "route-map": "M"}]}),
                    )
                ),
                [med_is(r2, N1, 50), med_is(r2, N2, 0)],
            ),
            (merge(metric_map("M", 70)), [med_is(r2, N1, 70), med_is(r2, N2, 0)]),
            (remove(binding), [med_is(r2, N1, 0), med_is(r2, N2, 0)]),
            (remove(map_xpath("M")), [med_is(r2, N1, 0)]),
        ],
    )


def test_vpn_network_route_map(tgen):
    """The route-map M of the VPN network VN and M in one commit: r2 has
    VN with M's MED; an edit of M alone changes it, the removal of the
    binding takes it away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    entry = {
        "administrator": 65000,
        "assigned-number": 7,
        "prefix": VN,
        "route-map": "M",
    }
    binding = (
        BGP
        + "/address-family/ipv4-vpn/network/rd-as2"
        + "[administrator='65000'][assigned-number='7'][prefix='%s']/route-map" % VN
    )
    steps(
        tgen,
        [
            (
                merge(
                    joined(
                        metric_map("M", 50),
                        bgp(
                            {
                                "address-family": {
                                    "ipv4-vpn": {"network": {"rd-as2": [entry]}}
                                }
                            }
                        ),
                    )
                ),
                [vpn_med_is(r2, RD, VN, 50)],
            ),
            (merge(metric_map("M", 70)), [vpn_med_is(r2, RD, VN, 70)]),
            (remove(binding), [vpn_med_is(r2, RD, VN, 0)]),
            (remove(map_xpath("M")), [vpn_med_is(r2, RD, VN, 0)]),
        ],
    )


def vpn_neighbor(leaf, name):
    "r1's neighbor r2 with the binding leaf (naming name) in IPv4 VPN."
    family = {"ipv4-vpn": {leaf: name}}
    return bgp({"neighbor": [{"address": R2, "address-family": family}]})


def vpn_binding(leaf):
    return BGP + "/neighbor[address='%s']/address-family/ipv4-vpn/%s" % (R2, leaf)


@pytest.mark.parametrize(
    "leaf,router,rd,prefix",
    [
        ("import-route-map", "r1", RD2, RV),
        ("export-route-map", "r2", RD, VN),
    ],
    ids=["import", "export"],
)
def test_vpn_neighbor_route_map(tgen, leaf, router, rd, prefix):
    """The map M of r1's neighbor r2 in IPv4 VPN and M in one commit: the
    VPN route it applies to (RV at r1 inbound, VN at r2 outbound) has M's
    MED, IPv4 unicast does not; an edit of M alone changes it, the removal
    of the binding takes it away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    at, r2 = tgen.gears[router], tgen.gears["r2"]
    steps(
        tgen,
        [
            (
                merge(joined(metric_map("M", 50), vpn_neighbor(leaf, "M"))),
                [vpn_med_is(at, rd, prefix, 50), med_is(r2, N1, 0)],
            ),
            (merge(metric_map("M", 70)), [vpn_med_is(at, rd, prefix, 70)]),
            (remove(vpn_binding(leaf)), [vpn_med_is(at, rd, prefix, 0)]),
            (remove(map_xpath("M")), [vpn_med_is(at, rd, prefix, 0)]),
        ],
    )


def test_vpn_neighbor_prefix_list(tgen):
    """The import prefix-list P of r1's neighbor r2 in IPv4 VPN, permitting
    RV, and P in one commit: r1 keeps RV. An edit of P alone that permits
    another prefix takes RV away, the removal of the binding brings it
    back."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    leaf = "import-prefix-list"
    steps(
        tgen,
        [
            (
                merge(joined(prefix_lists(("P", RV)), vpn_neighbor(leaf, "P"))),
                [vpn_med_is(r1, RD2, RV, 0)],
            ),
            (merge(prefix_lists(("P", A))), [vpn_med_is(r1, RD2, RV, ABSENT)]),
            (remove(vpn_binding(leaf)), [vpn_med_is(r1, RD2, RV, 0)]),
            (remove(FILTER + "/prefix-list[type='ipv4'][name='P']"), []),
        ],
    )


def state_has(r1, text, present=True):
    "A check: a line of what r1's bgpd runs with holds text (or none does)."

    def check():
        lines = r1.vtysh_cmd("show bgp state-text").splitlines()
        assert "router bgp 65001" in lines, "no base instance in %s" % lines
        got = any(text in line for line in lines)
        if got == present:
            return None
        return "a line holds '%s': %s, not %s" % (text, got, present)

    return check


def test_redistribute_route_map(tgen):
    """The route-map M of the redistribution of connected routes and M in
    one commit: r2 has LO with M's MED; an edit of M alone changes it,
    the removal of the binding takes it away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    entry = UNICAST + "/redistribute[protocol='connected']"
    steps(
        tgen,
        [
            (
                merge(unicast({"redistribute": [{"protocol": "connected"}]})),
                [med_is(r2, LO, 0)],
            ),
            (
                merge(
                    joined(
                        metric_map("M", 50),
                        unicast(
                            {
                                "redistribute": [
                                    {"protocol": "connected", "route-map": "M"}
                                ]
                            }
                        ),
                    )
                ),
                [med_is(r2, LO, 50)],
            ),
            (merge(metric_map("M", 70)), [med_is(r2, LO, 70)]),
            (remove(entry + "/route-map"), [med_is(r2, LO, 0)]),
            (remove(entry, map_xpath("M")), [med_is(r2, LO, ABSENT)]),
        ],
    )


NUMBERED = [
    ("redistribute-ospf-instance", "instance", 2, "redistribute ospf 2"),
    ("redistribute-table", "table-id", 10, "redistribute table 10"),
    ("redistribute-table-direct", "table-id", 100, "redistribute table-direct 100"),
]


@pytest.mark.parametrize(
    "lst,key,value,line", NUMBERED, ids=[case[0] for case in NUMBERED]
)
def test_numbered_redistribute_route_map(tgen, lst, key, value, line):
    """The route-map M of a numbered redistribution and M in one commit,
    then another map N in its place, then none: bgpd runs with each."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    entry = UNICAST + "/%s[%s='%s']" % (lst, key, value)
    maps = metric_map("M", 50)
    maps["frr-route-map:lib"]["route-map"] += metric_map("N", 60)["frr-route-map:lib"][
        "route-map"
    ]
    steps(
        tgen,
        [
            (merge(unicast({lst: [{key: value}]})), [state_has(r1, line)]),
            (
                merge(joined(maps, unicast({lst: [{key: value, "route-map": "M"}]}))),
                [state_has(r1, line + " route-map M")],
            ),
            (
                merge(unicast({lst: [{key: value, "route-map": "N"}]})),
                [state_has(r1, line + " route-map N")],
            ),
            (
                remove(entry + "/route-map"),
                [state_has(r1, line), state_has(r1, "route-map", False)],
            ),
            (
                remove(entry, map_xpath("M"), map_xpath("N")),
                [state_has(r1, line, False)],
            ),
        ],
    )


def test_aggregate_route_map(tgen):
    """The route-map M of the aggregate of N1 and N2 and M in one commit:
    r2 has the aggregate with M's MED; an edit of M alone changes it, the
    removal of the binding takes it away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    entry = UNICAST + "/aggregate[prefix='%s']" % AGGREGATE
    steps(
        tgen,
        [
            (
                merge(unicast({"aggregate": [{"prefix": AGGREGATE}]})),
                [med_is(r2, AGGREGATE, 0)],
            ),
            (
                merge(
                    joined(
                        metric_map("M", 50),
                        unicast(
                            {"aggregate": [{"prefix": AGGREGATE, "route-map": "M"}]}
                        ),
                    )
                ),
                [med_is(r2, AGGREGATE, 50)],
            ),
            (merge(metric_map("M", 70)), [med_is(r2, AGGREGATE, 70)]),
            (remove(entry + "/route-map"), [med_is(r2, AGGREGATE, 0)]),
            (remove(entry, map_xpath("M")), [med_is(r2, AGGREGATE, ABSENT)]),
        ],
    )


def test_aggregate_suppress_route_map(tgen):
    """The suppress map S of the aggregate of N1 and N2 and S in one
    commit: r2 lacks the network S permits (N1). An edit of S alone to
    another list moves the suppression to N2, the removal of the binding
    gives r2 both."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    entry = UNICAST + "/aggregate[prefix='%s']" % AGGREGATE
    lists = prefix_lists(("P1", N1), ("P2", N2))
    plists = [FILTER + "/prefix-list[type='ipv4'][name='%s']" % n for n in ("P1", "P2")]
    steps(
        tgen,
        [
            (
                merge(unicast({"aggregate": [{"prefix": AGGREGATE}]})),
                [med_is(r2, AGGREGATE, 0), med_is(r2, N1, 0), med_is(r2, N2, 0)],
            ),
            (
                merge(
                    joined(
                        prefix_map("S", "P1"),
                        lists,
                        unicast(
                            {
                                "aggregate": [
                                    {"prefix": AGGREGATE, "suppress-route-map": "S"}
                                ]
                            }
                        ),
                    )
                ),
                [med_is(r2, N1, ABSENT), med_is(r2, N2, 0), med_is(r2, AGGREGATE, 0)],
            ),
            (
                merge(prefix_map("S", "P2")),
                [med_is(r2, N1, 0), med_is(r2, N2, ABSENT)],
            ),
            (
                remove(entry + "/suppress-route-map"),
                [med_is(r2, N1, 0), med_is(r2, N2, 0), med_is(r2, AGGREGATE, 0)],
            ),
            (
                remove(entry, map_xpath("S"), *plists),
                [med_is(r2, AGGREGATE, ABSENT), med_is(r2, N1, 0)],
            ),
        ],
    )


def rib_metric(router, prefix):
    "The metric of the selected BGP route of prefix in router's zebra, ABSENT: none."
    out = json.loads(router.vtysh_cmd("show ip route %s json" % prefix))
    for route in out.get(prefix, []):
        if route.get("protocol") == "bgp" and route.get("selected") is True:
            return route.get("metric")
    return ABSENT


def rib_metric_is(router, prefix, want):
    return is_(
        "the metric of %s in %s's zebra" % (prefix, router.name),
        lambda: rib_metric(router, prefix),
        want,
    )


def test_rib_route_map(tgen):
    """The RIB map M of IPv4 unicast and M in one commit: r1's zebra has A
    with M's metric, r2's MED of N1 stays; an edit of M alone changes the
    metric, the removal of the binding gives zebra the route's own."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    steps(
        tgen,
        [
            (
                merge(joined(metric_map("M", 50), unicast({"rib-route-map": "M"}))),
                [rib_metric_is(r1, A, 50), rib_metric_is(r1, B, 50), med_is(r1, A, 0)],
            ),
            (merge(metric_map("M", 70)), [rib_metric_is(r1, A, 70)]),
            (
                remove(UNICAST + "/rib-route-map"),
                [rib_metric_is(r1, A, 0), rib_metric_is(r1, B, 0)],
            ),
            (remove(map_xpath("M")), [rib_metric_is(r1, A, 0), med_is(r2, N1, 0)]),
        ],
    )


RED = "/frr-vrf:vrf[name='RED']"
BASE_LEAK = UNICAST + "/vpn-leaking"
RED_LEAK = RED + "/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking"


def leaking(base, red):
    """The vpn-leaking of IPv4 unicast of the base instance (base) and of
    RED (red), RED with its BGP."""
    red_bgp = {
        "autonomous-system": 65001,
        "router-id": "10.10.1.1",
        "address-family": {"ipv4-unicast": {"vpn-leaking": red}},
    }
    return {
        "frr-vrf:vrf": [
            {
                "name": "default",
                "frr-bgp:bgp": {
                    "address-family": {"ipv4-unicast": {"vpn-leaking": base}}
                },
            },
            {"name": "RED", "linux-vrf": "red", "frr-bgp:bgp": red_bgp},
        ]
    }


SOURCE = {
    "export-route-distinguisher": {
        "as2": {"administrator": 65001, "assigned-number": 1}
    }
}
IMPORTER = {"import-from-instance": [{"instance": "default"}]}


@pytest.mark.parametrize(
    "side,leaf",
    [("red", "import-route-map"), ("base", "export-route-map")],
    ids=["import", "export"],
)
def test_leaking_route_map(tgen, side, leaf):
    """RED imports the base instance. The map M of the leaking (RED's
    import map, the base's export map) and M in one commit: RED has A
    with M's MED; an edit of M alone changes it, the removal of the
    binding takes it away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    base, red = dict(SOURCE), dict(IMPORTER)
    (red if side == "red" else base)[leaf] = "M"
    binding = (RED_LEAK if side == "red" else BASE_LEAK) + "/" + leaf
    steps(
        tgen,
        [
            (
                merge(leaking(SOURCE, IMPORTER)),
                [med_is(r1, A, 0, "red"), med_is(r1, N1, 0, "red")],
            ),
            (
                merge(joined(metric_map("M", 50), leaking(base, red))),
                [med_is(r1, A, 50, "red"), med_is(r1, N1, 50, "red")],
            ),
            (merge(metric_map("M", 70)), [med_is(r1, A, 70, "red")]),
            (remove(binding), [med_is(r1, A, 0, "red"), med_is(r1, N1, 0, "red")]),
            (
                remove(RED, BASE_LEAK, map_xpath("M")),
                [med_is(r1, A, 0)],
            ),
        ],
    )


def test_missing_route_map_refused(tgen):
    "The route-map of a network that is not in the tree is refused by mgmtd."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_refused(
        r1,
        "merge",
        "/",
        unicast({"network": [{"prefix": N1, "route-map": "NONE"}]}),
        "NONE",
        ROOTS,
        lambda: _all_hold([med_is(r2, N1, 0)]),
    )


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
