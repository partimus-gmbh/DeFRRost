#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route-map, the lists it names and a neighbor's import route-map, in one
commit through mgmtd, for bgpd --model and ospfd.

r1 runs mgmtd, zebra, staticd, ospfd and bgpd --model. Its ospfd
redistributes the statics 10.99.1.0/24 and 10.99.2.0/24 by route-map M (a
text binding of ospfd). r2 runs a model bgpd and ospfd: it sends r1
203.0.113.0/24 and 203.0.115.0/24 with the community 65002:1 and
203.0.114.0/24 with 65002:2, and shows which external LSAs r1 originates.

The policy: M entry 10 permits what community-list C and prefix-list P
both match and calls M2, which sets the local preference. M entry 20
permits what prefix-list Q matches (10.99.2.0/24). In bgpd 203.0.113.0/24
passes. In ospfd entry 10 has BGP clauses it does not apply and never
matches: 10.99.1.0/24, which P names, is not redistributed, 10.99.2.0/24
is.

bgpd --model applies a change of a map or of a list a map names inside
the commit that carries it, with the other changes of the commit: one
inbound replay per peer, and no route-map update timer.

The route-maps and lists are not owned by the MD-CLI: the edits that put a
map and its binding into one commit go through mgmtd's native frontend
(lib.mgmt_edit.native_edit_ok), as an edit of the root.
"""

import copy
import json

import pytest
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    edit_refused,
    edits_ok,
    native_edit_ok,
    native_edit_refused,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.ospfd, pytest.mark.mgmtd]

R1 = "192.0.2.1"
R2 = "192.0.2.2"
A = "203.0.113.0/24"
B = "203.0.114.0/24"
D = "203.0.115.0/24"
ROUTER_IDS = {"r1": "1.1.1.1", "r2": "2.2.2.2"}

RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
POLICY = "/frr-bgp-policy:bgp-policy"
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
FAMILY = BGP + "/neighbor[address='%s']/address-family/ipv4-unicast" % R2

INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": R2,
            "remote-as": 65002,
            "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
        }
    ],
}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model and ospfd, r2 with bgpd --model, on s1."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


# The policy objects, as JSON of their modules.


def match(condition, value):
    return {"condition": condition, "rmap-match-condition": value}


def comm_list(name):
    return match(
        "frr-bgp-route-map:match-community",
        {"frr-bgp-route-map:comm-list": {"comm-list-name": name}},
    )


def prefix_list(name):
    return match("frr-route-map:ipv4-prefix-list", {"list-name": name})


def local_pref(value):
    return {
        "action": "frr-bgp-route-map:set-local-preference",
        "rmap-set-action": {"frr-bgp-route-map:local-pref": str(value)},
    }


def route_map(name, entries):
    return {"name": name, "entry": entries}


def map_m():
    return route_map(
        "M",
        [
            {
                "sequence": 10,
                "action": "permit",
                "call": "M2",
                "match-condition": [comm_list("C"), prefix_list("P")],
            },
            {"sequence": 20, "action": "permit", "match-condition": [prefix_list("Q")]},
        ],
    )


def map_m2(preference, *more):
    sets = [local_pref(preference)] + list(more)
    return route_map("M2", [{"sequence": 10, "action": "permit", "set-action": sets}])


def plist(name, prefixes):
    entries = [
        {"sequence": 5 * (i + 1), "action": "permit", "ipv4-prefix": prefix}
        for i, prefix in enumerate(prefixes)
    ]
    return {"type": "ipv4", "name": name, "entry": entries}


def clist_entry(sequence, low):
    return {
        "sequence": sequence,
        "action": "permit",
        "community": [{"global-admin": 65002, "local-admin": low}],
    }


def clist(*lows):
    entries = [clist_entry(5 * (i + 1), low) for i, low in enumerate(lows)]
    return {"name": "C", "type": "standard", "entry": entries}


def binding(family):
    "The BGP of r1's default l3vpn with r2's IPv4 unicast settings family."
    return {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {
                        "neighbor": [
                            {
                                "address": R2,
                                "address-family": {"ipv4-unicast": family},
                            }
                        ]
                    },
                }
            ]
        }
    }


def policy(preference=200):
    "M, M2, P, Q and C: the objects of the policy without a binding."
    return {
        "frr-route-map:lib": {"route-map": [map_m(), map_m2(preference)]},
        "frr-filter:lib": {
            "prefix-list": [
                plist("P", [A, B, "10.99.1.0/24"]),
                plist("Q", ["10.99.2.0/24"]),
            ]
        },
        "frr-bgp-policy:bgp-policy": {"community-list": [clist(1)]},
    }


def whole_policy(preference=200):
    "M, M2, P, Q, C and r2's import route-map M: one edit of the root."
    data = policy(preference)
    data.update(binding({"import-route-map": "M"}))
    return data


# What r1 and r2 hold.


def bgp_routes(r1):
    "r1's IPv4 unicast routes: prefix to the local preference of its best path."
    out = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast json"))
    assert "routes" in out, "no IPv4 unicast table in r1's bgpd: %s" % out
    result = {}
    for prefix, paths in out["routes"].items():
        for path in paths:
            # the table's view of a path: "bestpath" is true for the best
            if path.get("bestpath") is True:
                result[prefix] = path.get("locPrf", 100)
    return result


@retry(retry_timeout=60, retry_sleep=0.5)
def _wait_routes(r1, want):
    "r1's routes are want, prefix to local preference."
    got = bgp_routes(r1)
    return None if got == want else "r1 holds %s, not %s" % (got, want)


def wait_routes(r1, want):
    result = _wait_routes(r1, want)
    assert result is None, result


def externals(router, router_id):
    """The live AS-external LSAs of router_id in router's database: link
    state ID to sequence number."""
    out = router.vtysh_cmd("show ip ospf database external json", isjson=True)
    assert out.get("routerId") == ROUTER_IDS[router.name], "no database of %s: %s" % (
        router.name,
        out,
    )
    return {
        lsa["linkStateId"]: lsa["lsaSeqNumber"]
        for lsa in out.get("asExternalLinkStates", [])
        if lsa.get("advertisingRouter") == router_id and lsa.get("lsaAge", 0) < 3600
    }


@retry(retry_timeout=60, retry_sleep=0.5)
def _wait_externals(r2, present, absent):
    "r2 holds r1's live LSAs of present and none of absent."
    got = externals(r2, ROUTER_IDS["r1"])
    missing = [p for p in present if p not in got]
    there = [p for p in absent if p in got]
    if missing or there:
        return "r2 has %s from r1: missing %s, unwanted %s" % (got, missing, there)
    return None


def wait_externals(r2, present, absent):
    result = _wait_externals(r2, present, absent)
    assert result is None, result


def inactive(r1, daemon, name, sequence):
    "The inactive clauses of entry sequence of route-map name in daemon."
    out = r1.vtysh_cmd("show route-map %s json" % name, isjson=True, daemon=daemon)
    assert isinstance(out, dict) and daemon in out, "%s did not answer: %s" % (
        daemon,
        out,
    )
    maps = out[daemon]
    assert name in maps, "%s has no route-map %s: %s" % (daemon, name, maps)
    for rule in maps[name].get("rules", []):
        if rule.get("sequenceNumber") == sequence:
            return [c["clause"] for c in rule.get("inactiveClauses", [])]
    raise AssertionError("%s's route-map %s has no entry %s" % (daemon, name, sequence))


@retry(retry_timeout=30)
def _wait_backends(r1, names, present=True):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    wrong = [name for name in names if (name in out) != present]
    if wrong:
        return "%s %s backends of mgmtd: %s" % (
            wrong,
            "are not" if present else "are still",
            out,
        )
    return None


def wait_backends(r1, names, present=True):
    result = _wait_backends(r1, names, present)
    assert result is None, result


def stop(r1, daemons):
    r1.net.killRouterDaemons(daemons)
    wait_backends(r1, daemons, present=False)


def start(r1, daemons):
    r1.net.startRouterDaemons(daemons)
    config_loads_ok(r1)
    wait_backends(r1, daemons)


def refreshes_sent(r1):
    "The ROUTE-REFRESH messages r1 sent to r2."
    out = json.loads(r1.vtysh_cmd("show bgp neighbor %s json" % R2))
    assert R2 in out and "messageStats" in out[R2], "no neighbor %s: %s" % (R2, out)
    return out[R2]["messageStats"]["routeRefreshSent"]


def no_update_timer(r1):
    """A check right after a commit: r1's bgpd has no route-map update
    timer running, the commit applied the policy change itself."""
    out = json.loads(r1.vtysh_cmd("show bgp router json"))
    assert "bgpRmapDelayTimerRemaining" in out, "no timer in %s" % out
    assert out["bgpRmapDelayTimerRemaining"] == 0, "a route-map update waits: %s" % out


def steady(r1, routes):
    "A check for a refusal: r1's routes are still routes."

    def check():
        got = bgp_routes(r1)
        assert got == routes, "r1 holds %s, not %s" % (got, routes)

    return check


ALL = {A: 100, B: 100, D: 100}


def test_routes_without_policy(tgen):
    "Without an import route-map r1 has all three routes, ospfd no LSA (no map M)."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    config_loads_ok(r1)
    config_loads_ok(r2)
    wait_backends(r1, ["bgpd", "ospfd"])
    edits_ok(r1, [("replace", BGP, {"frr-bgp:bgp": INSTANCE})])
    wait_routes(r1, ALL)
    wait_externals(r2, [], ["10.99.1.0", "10.99.2.0"])


def text_to_bgpd(r1, lines):
    "Lines of configuration text sent to r1's bgpd alone: status and output."
    args = " ".join("-c '%s'" % line for line in ["configure terminal"] + lines)
    status, out, err = r1.net.cmd_status("vtysh -d bgpd " + args, warn=False)
    return status, out + err


def test_policy_without_binding(tgen):
    """M, M2, P, Q and C in one commit, no binding: ospfd's entry 10 (BGP
    clauses) never matches, its entry 20 does, and bgpd holds both maps
    and applies every clause. bgpd takes route-maps and lists from mgmtd
    alone: their text sent to it is an unknown command. Then the policy is
    taken away again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "merge", "/", policy())
    wait_externals(r2, ["10.99.2.0"], ["10.99.1.0"])
    assert inactive(r1, "ospfd", "M", 10), "ospfd applies M's entry 10"
    assert inactive(r1, "bgpd", "M", 10) == [], "bgpd does not apply M's entry 10"
    assert inactive(r1, "bgpd", "M", 20) == [], "bgpd does not apply M's entry 20"
    assert inactive(r1, "bgpd", "M2", 10) == [], "bgpd does not apply M2's entry 10"
    for line in (
        "route-map T permit 10",
        "ip prefix-list T seq 5 permit 10.0.0.0/8",
        "access-list T permit any",
    ):
        status, out = text_to_bgpd(r1, [line])
        assert status != 0 and "Unknown command" in out, "%s: %s" % (line, out)
    out = r1.vtysh_cmd("show route-map json", isjson=True, daemon="bgpd")
    assert isinstance(out, dict) and "bgpd" in out, "bgpd did not answer: %s" % out
    assert sorted(out["bgpd"]) == ["M", "M2"], out
    for xpath in (
        RMAP + "/route-map[name='M']",
        RMAP + "/route-map[name='M2']",
        FILTER + "/prefix-list[type='ipv4'][name='P']",
        FILTER + "/prefix-list[type='ipv4'][name='Q']",
        POLICY + "/community-list[name='C']",
    ):
        native_edit_ok(r1, "remove", xpath)
    wait_externals(r2, [], ["10.99.1.0", "10.99.2.0"])
    wait_routes(r1, ALL)


def test_map_lists_and_binding_in_one_commit(tgen):
    """One commit: M, M2, P, Q, C and r2's import route-map M. r1 keeps
    203.0.113.0/24 alone, with M2's local preference. ospfd's entry 10
    (BGP clauses) never matches, its entry 20 does."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    sent = refreshes_sent(r1)
    native_edit_ok(r1, "merge", "/", whole_policy())
    no_update_timer(r1)
    wait_externals(r2, ["10.99.2.0"], ["10.99.1.0"])
    assert inactive(r1, "ospfd", "M", 10), "ospfd applies M's entry 10"
    assert inactive(r1, "bgpd", "M", 10) == [], "bgpd does not apply M's entry 10"
    assert inactive(r1, "bgpd", "M", 20) == [], "bgpd does not apply M's entry 20"
    wait_routes(r1, {A: 200})
    # the binding and the new map both ask r2 again: one request
    assert refreshes_sent(r1) == sent + 1, "r1 sent %d ROUTE-REFRESH, not 1" % (
        refreshes_sent(r1) - sent
    )


def test_list_edit_moves_bgp_only(tgen):
    """C permits 65002:2 too: r1 takes 203.0.114.0/24. ospfd's LSAs keep
    their sequence numbers."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = externals(r2, ROUTER_IDS["r1"])
    edit_ok(
        r1,
        "merge",
        POLICY + "/community-list[name='C']",
        {"frr-bgp-policy:community-list": [clist(1, 2)]},
    )
    no_update_timer(r1)
    wait_routes(r1, {A: 200, B: 200})
    assert externals(r2, ROUTER_IDS["r1"]) == before


def test_called_map_edit(tgen):
    "M2, which M calls, sets 300: the routes of r2 at r1 follow."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    native_edit_ok(
        r1, "merge", "/", {"frr-route-map:lib": {"route-map": [map_m2(300)]}}
    )
    no_update_timer(r1)
    wait_routes(r1, {A: 300, B: 300})


REFUSED_HELD = {A: 300, B: 300}


def test_refusals_with_the_daemons_stopped(tgen):
    """bgpd and ospfd stopped: mgmtd refuses the delete of C while M names
    it, a call cycle, an OSPF set clause in a map only a BGP neighbor
    names, and a set clause in an allow-own-as map. Started again, they
    hold what they held."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    stop(r1, ["bgpd", "ospfd"])
    edit_refused(
        r1,
        "delete",
        POLICY + "/community-list[name='C']",
        None,
        "route-map M entry 10 names community-list C, which does not exist",
        POLICY,
    )
    cycle = map_m2(300)
    cycle["entry"][0]["call"] = "M"
    native_edit_refused(
        r1,
        "merge",
        "/",
        {"frr-route-map:lib": {"route-map": [cycle]}},
        "route-map M2 entry 10 calls route-map M, a call cycle",
        [RMAP],
    )
    ospf_set = {
        "action": "frr-ospf-route-map:metric-type",
        "rmap-set-action": {"frr-ospf-route-map:metric-type": "type-1"},
    }
    native_edit_refused(
        r1,
        "merge",
        "/",
        {"frr-route-map:lib": {"route-map": [map_m2(300, ospf_set)]}},
        "route-map M2 entry 10: frr-ospf-route-map:metric-type is never applied "
        "in a bgp-import map",
        [RMAP],
    )
    own_as = {"frr-route-map:lib": {"route-map": [route_map("M3", [])]}}
    own_as["frr-route-map:lib"]["route-map"][0]["entry"] = [
        {"sequence": 10, "action": "permit", "set-action": [local_pref(50)]}
    ]
    own_as.update(binding({"allow-own-as": 1, "allow-own-as-route-map": "M3"}))
    native_edit_refused(
        r1,
        "merge",
        "/",
        own_as,
        "route-map M3 entry 10: frr-bgp-route-map:set-local-preference is never "
        "applied in a bgp-allow-own-as map",
        [RMAP, BGP],
    )
    start(r1, ["bgpd", "ospfd"])
    wait_routes(r1, REFUSED_HELD)


def test_rpki_without_module(tgen):
    """match rpki in M: bgpd without -M rpki refuses it. With bgpd stopped
    mgmtd takes it, and the bgpd that starts holds the entry as inactive:
    it never matches (it would permit 203.0.115.0/24 with 999)."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    rpki = route_map(
        "M",
        [
            {
                "sequence": 5,
                "action": "permit",
                "match-condition": [
                    match(
                        "frr-bgp-route-map:rpki", {"frr-bgp-route-map:rpki": "notfound"}
                    )
                ],
                "set-action": [local_pref(999)],
            }
        ],
    )
    data = {"frr-route-map:lib": {"route-map": [rpki]}}
    native_edit_refused(
        r1,
        "merge",
        "/",
        data,
        "its module is not loaded: bgpd -M rpki",
        [RMAP],
        steady(r1, REFUSED_HELD),
    )
    stop(r1, ["bgpd"])
    native_edit_ok(r1, "merge", "/", data)
    start(r1, ["bgpd"])
    wait_routes(r1, REFUSED_HELD)
    assert inactive(r1, "bgpd", "M", 5) == ["frr-bgp-route-map:rpki"]
    native_edit_ok(r1, "remove", RMAP + "/route-map[name='M']/entry[sequence='5']")
    wait_routes(r1, REFUSED_HELD)


def test_one_commit_with_the_daemons_stopped(tgen):
    """The policy and its binding taken away, then put back in one commit
    while bgpd and ospfd are stopped: each takes it at its start, with
    the result of the live commit."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", FAMILY + "/import-route-map")
    wait_routes(r1, ALL)
    for xpath in (
        RMAP + "/route-map[name='M']",
        RMAP + "/route-map[name='M2']",
        FILTER + "/prefix-list[type='ipv4'][name='P']",
        FILTER + "/prefix-list[type='ipv4'][name='Q']",
    ):
        native_edit_ok(r1, "remove", xpath)
    edit_ok(r1, "delete", POLICY + "/community-list[name='C']")
    wait_externals(r2, [], ["10.99.1.0", "10.99.2.0"])
    stop(r1, ["bgpd", "ospfd"])
    native_edit_ok(r1, "merge", "/", copy.deepcopy(whole_policy()))
    start(r1, ["bgpd", "ospfd"])
    wait_routes(r1, {A: 200})
    wait_externals(r2, ["10.99.2.0"], ["10.99.1.0"])
    assert inactive(r1, "ospfd", "M", 10), "ospfd applies M's entry 10"


def group_binding(name):
    "Group G with the import route-map name (None: none), r2 its member."
    family = {"import-route-map": name} if name else {}
    return {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {
                        "group": [
                            {"name": "G", "address-family": {"ipv4-unicast": family}}
                        ],
                        "neighbor": [{"address": R2, "group": "G"}],
                    },
                }
            ]
        }
    }


def map_n():
    "N permits every route with the local preference 150."
    return route_map(
        "N", [{"sequence": 10, "action": "permit", "set-action": [local_pref(150)]}]
    )


GROUP = BGP + "/group[name='G']/address-family/ipv4-unicast"


def test_import_map_inherited_and_overridden(tgen):
    """r2 joins group G, whose import route-map N its own M
    overrides. Without its own map r2 takes G's, which then changes to M,
    is overridden by r2's N again, and goes. Each step is one commit,
    applied at once."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    native_edit_ok(r1, "merge", "/", {"frr-route-map:lib": {"route-map": [map_n()]}})
    native_edit_ok(r1, "merge", "/", group_binding("N"))
    no_update_timer(r1)
    wait_routes(r1, {A: 200})
    steps = (
        ("remove", FAMILY + "/import-route-map", None, {A: 150, B: 150, D: 150}),
        ("merge", "/", group_binding("M"), {A: 200}),
        ("merge", "/", binding({"import-route-map": "N"}), {A: 150, B: 150, D: 150}),
        ("remove", FAMILY + "/import-route-map", None, {A: 200}),
        ("remove", GROUP + "/import-route-map", None, ALL),
    )
    for op, xpath, data, routes in steps:
        native_edit_ok(r1, op, xpath, data)
        no_update_timer(r1)
        wait_routes(r1, routes)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
