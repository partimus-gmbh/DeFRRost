#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Conditional advertisement of a neighbor's address family in bgpd --model:
the advertise-map, the condition and their route-maps in one commit, an
edit of each map alone, the sense of the condition, the condition met and
not met by a route that comes and goes, and the removal, without a
session reset.

r1 runs mgmtd, zebra and bgpd --model; r2, r3 and r4 a model bgpd as well (the
routers of this directory). r2 sends r1 A, B and D. r3 has the
conditional advertisement, r4 shows that the others of the update group
keep what they had.

A change of the configuration acts inside the commit: the scan of the
condition runs every 240 seconds there, longer than a step waits. The
condition read from the routes waits for the scan: its period is 5
seconds for the steps where a route of r2 comes and goes.
"""

import json

import pytest
from lib.mgmt_edit import config_loads_ok, edits_ok, native_edit_ok, native_edit_refused
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R2 = "192.0.2.2"
R3 = "192.0.2.3"
R4 = "192.0.2.4"
A = "203.0.113.0/24"
B = "203.0.114.0/24"
D = "203.0.115.0/24"
ABSENT = "198.51.100.0/24"
NET = "192.0.2.0/24"
ALL = {A, B, D}

RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
ROOTS = [RMAP, FILTER, BGP]
COND = BGP + "/neighbor[address='%s']/address-family/ipv4-unicast" % R3
COND += "/conditional-advertisement"

INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "conditional-advertisement-interval": 240,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": address,
            "remote-as": remote,
            "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
        }
        for address, remote in ((R2, 65002), (R3, 65003), (R4, 65004))
    ],
}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 to r4 with bgpd --model, on s1."
    tgen = Topogen({"s1": ("r1", "r2", "r3", "r4")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    for name in ("r2", "r3", "r4"):
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def route_map(name, plist_name):
    "Route-map name: entry 10 permits what the IPv4 prefix-list plist_name matches."
    condition = {
        "condition": "frr-route-map:ipv4-prefix-list",
        "rmap-match-condition": {"list-name": plist_name},
    }
    entry = {"sequence": 10, "action": "permit", "match-condition": [condition]}
    return {"name": name, "entry": [entry]}


def prefix_list(name, prefix):
    "The IPv4 prefix-list name, permitting prefix."
    entry = {"sequence": 5, "action": "permit", "ipv4-prefix": prefix}
    return {"type": "ipv4", "name": name, "entry": [entry]}


def lists(*items):
    return {"frr-filter:lib": {"prefix-list": list(items)}}


def conditional(data):
    "data as the conditional advertisement of r3's IPv4 unicast in r1."
    family = {"ipv4-unicast": {"conditional-advertisement": data}}
    neighbor = {"address": R3, "address-family": family}
    return {
        "frr-services:services": {
            "l3vpn": [{"name": "default", "frr-bgp:bgp": {"neighbor": [neighbor]}}]
        }
    }


def interval(seconds):
    "A commit of the period of the scan of the condition."
    return lambda tgen: native_edit_ok(
        tgen.gears["r1"],
        "merge",
        "/",
        {
            "frr-services:services": {
                "l3vpn": [
                    {
                        "name": "default",
                        "frr-bgp:bgp": {"conditional-advertisement-interval": seconds},
                    }
                ]
            }
        },
    )


def prefixes(router):
    "The prefixes of router's IPv4 unicast table that have a best path."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    assert "routes" in out, "no IPv4 unicast table in %s's bgpd: %s" % (
        router.name,
        out,
    )
    return {
        prefix
        for prefix, paths in out["routes"].items()
        if any(path.get("bestpath") is True for path in paths)
    }


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_prefixes(router, want):
    got = prefixes(router)
    return None if got == want else "%s holds %s, not %s" % (router.name, got, want)


def wait_prefixes(router, want):
    "router holds the prefixes want, within the wait of a step."
    result = _wait_prefixes(router, want)
    assert result is None, result


def established(r1):
    "The established transitions of each of r1's neighbors."
    out = json.loads(r1.vtysh_cmd("show bgp neighbors json"))
    counts = {}
    for address in (R2, R3, R4):
        assert address in out, "r1 has no neighbor %s: %s" % (address, out)
        counts[address] = out[address]["connectionsEstablished"]
    return counts


def no_update_timer(r1):
    "r1's bgpd has no route-map update timer running."
    out = json.loads(r1.vtysh_cmd("show bgp router json"))
    assert "bgpRmapDelayTimerRemaining" in out, "no timer in %s" % out
    assert out["bgpRmapDelayTimerRemaining"] == 0, "a route-map update waits: %s" % out


def steps(tgen, commits):
    """Each step (a callable on tgen) with what r3 and r4 hold after it.
    No neighbor of r1 is reset in any step."""
    r1 = tgen.gears["r1"]
    before = established(r1)
    for step, want_r3, want_r4 in commits:
        step(tgen)
        no_update_timer(r1)
        wait_prefixes(tgen.gears["r3"], want_r3)
        wait_prefixes(tgen.gears["r4"], want_r4)
    assert established(r1) == before, "a session was reset: %s, then %s" % (
        before,
        established(r1),
    )


def merge(data):
    return lambda tgen: native_edit_ok(tgen.gears["r1"], "merge", "/", data)


def remove(*xpaths):
    def commit(tgen):
        for xpath in xpaths:
            native_edit_ok(tgen.gears["r1"], "remove", xpath)

    return commit


def r2_network(prefix, present):
    "A step: r2 originates prefix, or no longer."

    def step(tgen):
        path = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
        if present:
            family = {"ipv4-unicast": {"network": [{"prefix": prefix}]}}
            edits = [("merge", path, {"frr-bgp:bgp": {"address-family": family}})]
        else:
            network = "/address-family/ipv4-unicast/network[prefix='%s']" % prefix
            edits = [("remove", path + network, None)]
        edits_ok(tgen.gears["r2"], edits)

    return step


def test_sessions(tgen):
    "r1's neighbors come up: r3 and r4 get r2's routes."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    for name in ("r1", "r2", "r3", "r4"):
        config_loads_ok(tgen.gears[name])
    edits_ok(r1, [("replace", BGP, {"frr-bgp:bgp": INSTANCE})])
    for name in ("r1", "r3", "r4"):
        wait_prefixes(tgen.gears[name], ALL)


def test_conditional_advertisement(tgen):
    """r3's advertise-map ADV (B) with the non-exist condition COND (A) and
    their lists in one commit: A is there, r3 does not get B. ADV's list
    alone moves to D, COND's list alone to a prefix r1 has not and back,
    the sense alone to exist; then A goes and comes back at r2; the
    removal gives r3 all again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    maps = {
        "frr-route-map:lib": {
            "route-map": [route_map("ADV", "PA"), route_map("COND", "PC")]
        }
    }
    pair = {
        "advertise-route-map": "ADV",
        "condition": "non-exist",
        "condition-route-map": "COND",
    }
    first = dict(maps)
    first.update(lists(prefix_list("PA", B), prefix_list("PC", A)))
    first.update(conditional(pair))
    steps(
        tgen,
        [
            (merge(first), {A, D}, ALL),
            (merge(lists(prefix_list("PA", D))), {A, B}, ALL),
            (merge(lists(prefix_list("PC", ABSENT))), ALL, ALL),
            (merge(lists(prefix_list("PC", A))), {A, B}, ALL),
            (merge(conditional({"condition": "exist"})), ALL, ALL),
            (merge(conditional({"condition": "non-exist"})), {A, B}, ALL),
            (interval(5), {A, B}, ALL),
            (r2_network(A, False), {B, D}, {B, D}),
            (r2_network(A, True), {A, B}, ALL),
            (interval(240), {A, B}, ALL),
            (remove(COND), ALL, ALL),
            (
                remove(
                    RMAP + "/route-map[name='ADV']",
                    RMAP + "/route-map[name='COND']",
                    FILTER + "/prefix-list[type='ipv4'][name='PA']",
                    FILTER + "/prefix-list[type='ipv4'][name='PC']",
                ),
                ALL,
                ALL,
            ),
        ],
    )


def communities(router, prefix):
    "The communities of the best path of prefix in router's table, None for none."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix))
    best = [path for path in out.get("paths", []) if path.get("bestpath")]
    assert best, "%s has no best path of %s: %s" % (router.name, prefix, out)
    return best[0].get("community", {}).get("string")


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_communities(router, prefix, want):
    got = communities(router, prefix)
    return (
        None
        if got == want
        else "%s: %s carries %s, not %s"
        % (
            router.name,
            prefix,
            got,
            want,
        )
    )


def test_the_sets_of_the_advertise_map(tgen):
    """An advertise-map with a set clause: r3 gets B, whose condition (A)
    is met, with the community the map sets; r4, without the conditional
    advertisement, gets B as before."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    adv = route_map("ADV", "PA")
    adv["entry"][0]["set-action"] = [
        {
            "action": "frr-bgp-route-map:set-community",
            "rmap-set-action": {"frr-bgp-route-map:community-string": "65000:1"},
        }
    ]
    data = {"frr-route-map:lib": {"route-map": [adv, route_map("COND", "PC")]}}
    data.update(lists(prefix_list("PA", B), prefix_list("PC", A)))
    pair = {
        "advertise-route-map": "ADV",
        "condition": "exist",
        "condition-route-map": "COND",
    }
    data.update(conditional(pair))
    native_edit_ok(r1, "merge", "/", data)
    assert wait_communities(tgen.gears["r3"], B, "65000:1") is None
    assert wait_communities(tgen.gears["r4"], B, None) is None
    wait_prefixes(tgen.gears["r3"], ALL)
    remove(
        COND,
        RMAP + "/route-map[name='ADV']",
        RMAP + "/route-map[name='COND']",
        FILTER + "/prefix-list[type='ipv4'][name='PA']",
        FILTER + "/prefix-list[type='ipv4'][name='PC']",
    )(tgen)
    assert wait_communities(tgen.gears["r3"], B, None) is None


def test_missing_route_map_refused(tgen):
    "An advertise-map or a condition map that is not in the tree is refused by mgmtd."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    native_edit_refused(
        r1,
        "merge",
        "/",
        conditional(
            {
                "advertise-route-map": "NONE",
                "condition": "exist",
                "condition-route-map": "NONE",
            }
        ),
        "NONE",
        ROOTS,
        lambda: _wait_prefixes(r3, ALL),
    )


def test_condition_without_advertise_map_refused(tgen):
    "A condition without the advertise-map of its layer is refused."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    maps = {"frr-route-map:lib": {"route-map": [route_map("COND", "PC")]}}
    data = dict(maps)
    data.update(lists(prefix_list("PC", A)))
    data.update(conditional({"condition": "exist", "condition-route-map": "COND"}))
    native_edit_refused(
        r1,
        "merge",
        "/",
        data,
        "condition and condition-route-map are set only beside advertise-route-map",
        ROOTS,
        lambda: _wait_prefixes(r3, ALL),
    )


def updates_from_r1(r3):
    "The count of UPDATE messages r3 received from r1."
    out = json.loads(r3.vtysh_cmd("show bgp neighbors 192.0.2.1 json"))
    assert "192.0.2.1" in out, "r3 has no neighbor r1: %s" % out
    return out["192.0.2.1"]["messageStats"]["updatesRecv"]


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_update(r3, since, want):
    count = updates_from_r1(r3)
    if count <= since:
        return "r3 has no UPDATE from r1 since %d" % since
    got = prefixes(r3)
    return None if got == want else "r3 holds %s, not %s" % (got, want)


def wait_update(r3, since, want):
    """r3 holds the prefixes want, after an UPDATE from r1 that came after
    the count since."""
    result = _wait_update(r3, since, want)
    assert result is None, result


def test_advertised_routes_outlast_announcements(tgen):
    """r3's export route-map OUT denies B, its advertise-map ADV permits B
    with the exist condition COND. Not met (COND's list holds a prefix r1
    has not), r3 has no B. Met by a commit, B goes to r3 as the scan sends
    it, past OUT, and stays: after the announcement of the commit, and
    after the full announcement that answers a ROUTE-REFRESH of r3. The
    scan's period is 240 seconds, longer than a step waits."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    out = route_map("OUT", "PA")
    out["entry"][0]["action"] = "deny"
    out["entry"].append({"sequence": 20, "action": "permit"})
    maps = [out, route_map("ADV", "PA"), route_map("COND", "PC")]
    data = {"frr-route-map:lib": {"route-map": maps}}
    data.update(lists(prefix_list("PA", B), prefix_list("PC", ABSENT)))
    data.update(
        conditional(
            {
                "advertise-route-map": "ADV",
                "condition": "exist",
                "condition-route-map": "COND",
            }
        )
    )
    family = data["frr-services:services"]["l3vpn"][0]["frr-bgp:bgp"]["neighbor"][0]
    family["address-family"]["ipv4-unicast"]["export-route-map"] = "OUT"
    native_edit_ok(r1, "merge", "/", data)
    wait_prefixes(r3, {A, D})

    since = updates_from_r1(r3)
    native_edit_ok(r1, "merge", "/", lists(prefix_list("PC", A)))
    wait_update(r3, since, ALL)

    since = updates_from_r1(r3)
    r3.vtysh_cmd("clear bgp ipv4 unicast 192.0.2.1 soft in")
    wait_update(r3, since, ALL)


def r1_network(present):
    "A step: r1 originates NET, its connected prefix, or no longer."
    xpath = BGP + "/address-family/ipv4-unicast/network[prefix='%s']" % NET

    def step(tgen):
        if present:
            native_edit_ok(
                tgen.gears["r1"],
                "merge",
                "/",
                {
                    "frr-services:services": {
                        "l3vpn": [
                            {
                                "name": "default",
                                "frr-bgp:bgp": {
                                    "address-family": {
                                        "ipv4-unicast": {"network": [{"prefix": NET}]}
                                    }
                                },
                            }
                        ]
                    }
                },
            )
        else:
            native_edit_ok(tgen.gears["r1"], "remove", xpath)

    return step


def test_condition_met_by_a_local_route(tgen):
    """r3's advertise-map ADV (B) with the exist condition COND on NET, a
    prefix r1 originates itself. A network of r1 meets the condition and
    B goes to r3 at the next scan (its period 5 seconds), the removal of
    the network withdraws B again: no UPDATE received tells the scan."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    native_edit_ok(
        r1,
        "remove",
        BGP
        + "/neighbor[address='%s']/address-family/ipv4-unicast/export-route-map" % R3,
    )
    maps = {
        "frr-route-map:lib": {
            "route-map": [route_map("ADV", "PA"), route_map("COND", "PC")]
        }
    }
    first = dict(maps)
    first.update(lists(prefix_list("PA", B), prefix_list("PC", NET)))
    first.update(
        conditional(
            {
                "advertise-route-map": "ADV",
                "condition": "exist",
                "condition-route-map": "COND",
            }
        )
    )
    steps(
        tgen,
        [
            (merge(first), {A, D}, ALL),
            (interval(5), {A, D}, ALL),
            (r1_network(True), ALL | {NET}, ALL | {NET}),
            (r1_network(False), {A, D}, ALL),
            (interval(240), {A, D}, ALL),
            (
                remove(
                    COND,
                    RMAP + "/route-map[name='ADV']",
                    RMAP + "/route-map[name='COND']",
                    FILTER + "/prefix-list[type='ipv4'][name='PA']",
                    FILTER + "/prefix-list[type='ipv4'][name='PC']",
                ),
                ALL,
                ALL,
            ),
        ],
    )


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
