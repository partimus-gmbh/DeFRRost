#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route-map, the lists it names and a neighbor's import route-map, in one
commit through mgmtd, for bgpd --model and ospfd.

r1 runs mgmtd, zebra, staticd, ospfd and bgpd --model. Its ospfd
redistributes the statics 10.99.1.0/24 and 10.99.2.0/24 by policy O (a
text binding of ospfd). r2 runs a model bgpd and ospfd: it sends r1
203.0.113.0/24 and 203.0.115.0/24 with the community 65002:1 and
203.0.114.0/24 with 65002:2, and shows which external LSAs r1 originates.

The policy: M entry 10 accepts what community-list C and prefix-list P
both match and asks M2, which sets the local preference. M entry 20
accepts what prefix-list Q matches (10.99.2.0/24). In bgpd 203.0.113.0/24
passes. O accepts what Q matches, so ospfd redistributes 10.99.2.0/24
alone. A condition of BGP in O is refused at the commit.

bgpd --model applies a change of a map or of a list a map names inside
the commit that carries it, with the other changes of the commit: one
inbound replay per peer, and no route-map update timer.

The edits that put a policy and its binding, which stand in two modules,
into one commit go through mgmtd's native frontend
(lib.mgmt_edit.native_edit_ok), as an edit of the root.
"""

import copy
import json

import pytest
from lib.policy_statements import (
    ROOT,
    at,
    at_prefix_list,
    at_statement,
    community_list,
    entry,
    policy,
    prefix_list,
    rebind,
    statement,
    written,
)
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

BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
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


def local_pref(value):
    return {"local-preference": {"set": value}}


ASKED = {"list": "C", "match": "any-member"}


def map_m():
    ours = {
        "community": ASKED,
        "prefix-list": "P",
        "policy": "M2",
    }
    return statement(
        "M", entry(10, ours), entry(20, {"prefix-list": "Q"}), default="reject"
    )


def map_o(conditions=None):
    "What ospfd redistributes."
    return statement(
        "O", entry(10, conditions or {"prefix-list": "Q"}), default="reject"
    )


def map_m2(preference, conditions=None, more=None):
    action = dict(local_pref(preference), **(more or {}))
    return statement("M2", entry(10, conditions or {}, action), default="reject")


def clist(*lows):
    return community_list("C", " ".join("65002:%d" % low for low in lows))


def binding(family):
    "The BGP of r1's vrf default with r2's IPv4 unicast settings family."
    return {
        "frr-vrf:vrf": [
            {
                "name": "default",
                "frr-bgp:bgp": {
                    "neighbor": [
                        {"address": R2, "address-family": {"ipv4-unicast": family}}
                    ]
                },
            }
        ]
    }


def objects(preference=200):
    "M, M2, O, P, Q and C: the objects of the policy without a binding."
    return policy(
        map_m(),
        map_o(),
        map_m2(preference),
        prefix_list("P", A, B, "10.99.1.0/24"),
        prefix_list("Q", "10.99.2.0/24"),
        clist(1),
    )


def whole_policy(preference=200):
    "The objects and r2's import policy M: one edit of the root."
    data = objects(preference)
    data.update(binding({"import-policy": ["M"]}))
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


def inactive(r1, daemon, name, name_of):
    "The inactive clauses of entry name_of of route-map name in daemon."
    out = r1.vtysh_cmd("show route-map %s json" % name, isjson=True, daemon=daemon)
    assert isinstance(out, dict) and daemon in out, "%s did not answer: %s" % (
        daemon,
        out,
    )
    maps = out[daemon]
    assert name in maps, "%s has no route-map %s: %s" % (daemon, name, maps)
    for rule in maps[name].get("rules", []):
        if rule.get("name") == str(name_of):
            return [c["clause"] for c in rule.get("inactiveClauses", [])]
    raise AssertionError("%s's route-map %s has no entry %s" % (daemon, name, name_of))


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


ALL = {A: 100, B: 100, D: 100}


def test_routes_without_policy(tgen):
    "Without an import route-map r1 has all three routes, ospfd no LSA (no policy O)."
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
    """M, M2, O, P, Q and C in one commit, no binding in BGP: ospfd takes O,
    and bgpd holds all three and applies every clause. bgpd takes route-maps and lists from mgmtd
    alone: their text sent to it is an unknown command. Then the policy is
    taken away again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "merge", "/", objects())
    wait_externals(r2, ["10.99.2.0"], ["10.99.1.0"])
    assert inactive(r1, "ospfd", "O", 10) == [], "ospfd does not apply O"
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
    assert sorted(out["bgpd"]) == ["M", "M2", "O"], out
    for xpath in (
        at_statement("M"),
        at_statement("M2"),
        at_statement("O"),
        at_prefix_list("P"),
        at_prefix_list("Q"),
        at("community-list", "C"),
    ):
        native_edit_ok(r1, "remove", xpath)
    wait_externals(r2, [], ["10.99.1.0", "10.99.2.0"])
    wait_routes(r1, ALL)


def test_map_lists_and_binding_in_one_commit(tgen):
    """One commit: M, M2, O, P, Q, C and r2's import policy M. r1 keeps
    203.0.113.0/24 alone, with M2's local preference, and ospfd
    redistributes 10.99.2.0/24 alone."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    sent = refreshes_sent(r1)
    native_edit_ok(r1, "merge", "/", whole_policy())
    wait_externals(r2, ["10.99.2.0"], ["10.99.1.0"])
    assert inactive(r1, "ospfd", "O", 10) == [], "ospfd does not apply O"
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
    edit_ok(r1, *written(clist(1, 2)))
    wait_routes(r1, {A: 200, B: 200})
    assert externals(r2, ROUTER_IDS["r1"]) == before


def test_ospf_refuses_a_condition_of_bgp(tgen):
    "O asks for a community: ospfd refuses the commit, its LSAs stay."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = externals(r2, ROUTER_IDS["r1"])
    native_edit_refused(
        r1,
        "merge",
        "/",
        policy(map_o({"prefix-list": "Q", "community": ASKED})),
        'redistribute static route-map "O", entry "10": ospfd asks a route for '
        "prefix-list, next-hop, tag and policy and nothing else.",
        [ROOT],
    )
    assert inactive(r1, "ospfd", "O", 10) == [], "ospfd does not apply O"
    assert externals(r2, ROUTER_IDS["r1"]) == before


def test_called_map_edit(tgen):
    "M2, which M calls, sets 300: the routes of r2 at r1 follow."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    native_edit_ok(r1, "merge", "/", policy(map_m2(300)))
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
        at("community-list", "C"),
        None,
        'Invalid leafref value "C"',
        ROOT,
    )
    native_edit_refused(
        r1,
        "merge",
        "/",
        policy(map_m2(300, {"policy": "M"})),
        "The policy that is asked here asks this one: a circle.",
        [ROOT],
    )
    native_edit_refused(
        r1,
        "merge",
        "/",
        policy(map_m2(300, more={"metric-type": "type-1"})),
        "BGP does not apply this action.",
        [ROOT],
    )
    own_as = policy(statement("M3", entry(10, {}, local_pref(50))))
    own_as.update(binding({"allow-own-as": 1, "allow-own-as-policy": ["M3"]}))
    native_edit_refused(
        r1,
        "merge",
        "/",
        own_as,
        "This policy only decides. It changes no route.",
        [ROOT, BGP],
    )
    start(r1, ["bgpd", "ospfd"])
    wait_routes(r1, REFUSED_HELD)


def test_rpki_without_module(tgen):
    """A condition on the RPKI state in front of M's entries, which bgpd
    without -M rpki cannot ask: bgpd holds the entry as inactive and it never
    matches (it would permit 203.0.115.0/24 with 999), by a commit and at the
    start of bgpd."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    unknown = entry(5, {"rpki": "notfound"}, local_pref(999))
    in_front = statement("M", unknown, *map_m()["entry"], default="reject")
    edit_ok(r1, *written(in_front))
    assert inactive(r1, "bgpd", "M", 5) == ["rpki"]
    wait_routes(r1, REFUSED_HELD)
    stop(r1, ["bgpd"])
    start(r1, ["bgpd"])
    wait_routes(r1, REFUSED_HELD)
    assert inactive(r1, "bgpd", "M", 5) == ["rpki"]
    native_edit_ok(r1, "remove", at_statement("M", 5))
    wait_routes(r1, REFUSED_HELD)


def test_one_commit_with_the_daemons_stopped(tgen):
    """The policy and its binding taken away, then put back in one commit
    while bgpd and ospfd are stopped: each takes it at its start, with
    the result of the live commit."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", FAMILY + "/import-policy")
    wait_routes(r1, ALL)
    for xpath in (
        at_statement("M"),
        at_statement("M2"),
        at_statement("O"),
        at_prefix_list("P"),
        at_prefix_list("Q"),
    ):
        native_edit_ok(r1, "remove", xpath)
    edit_ok(r1, "delete", at("community-list", "C"))
    wait_externals(r2, [], ["10.99.1.0", "10.99.2.0"])
    stop(r1, ["bgpd", "ospfd"])
    native_edit_ok(r1, "merge", "/", copy.deepcopy(whole_policy()))
    start(r1, ["bgpd", "ospfd"])
    wait_routes(r1, {A: 200})
    wait_externals(r2, ["10.99.2.0"], ["10.99.1.0"])
    assert inactive(r1, "ospfd", "O", 10) == [], "ospfd does not apply O"


def group_binding(name):
    "Group G with the import route-map name (None: none), r2 its member."
    family = {"import-policy": [name]} if name else {}
    return {
        "frr-vrf:vrf": [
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


def map_n():
    "N permits every route with the local preference 150."
    return statement("N", entry(10, {}, local_pref(150)))


GROUP = BGP + "/group[name='G']/address-family/ipv4-unicast"
M_ALONE = {"frr-bgp:ipv4-unicast": {"import-policy": ["M"]}}


def test_import_map_inherited_and_overridden(tgen):
    """r2 joins group G, whose import route-map N its own M
    overrides. Without its own map r2 takes G's, which then changes to M,
    is overridden by r2's N again, and goes. Each step is one commit,
    applied at once."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    native_edit_ok(r1, "merge", "/", policy(map_n()))
    native_edit_ok(r1, "merge", "/", group_binding("N"))
    wait_routes(r1, {A: 200})
    steps = (
        ("remove", FAMILY + "/import-policy", None, {A: 150, B: 150, D: 150}),
        ("rebind", GROUP, M_ALONE, {A: 200}),
        ("merge", "/", binding({"import-policy": ["N"]}), {A: 150, B: 150, D: 150}),
        ("remove", FAMILY + "/import-policy", None, {A: 200}),
        ("remove", GROUP + "/import-policy", None, ALL),
    )
    for op, xpath, data, routes in steps:
        if op == "rebind":
            edits_ok(r1, rebind(xpath, "/import-policy", data))
        else:
            native_edit_ok(r1, op, xpath, data)
        wait_routes(r1, routes)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
