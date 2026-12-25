#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Which routes an advertise-map selects in bgpd --model, seen at the
receiving neighbor r3, with an export route-map of r3 that denies P:

- before its condition was ever evaluated for r3, the advertise-map does
  not take the export route-map's place: P stays out, and a route of the
  map that the export route-map permits goes without the map's sets;
- the scan and every announcement decide on the attributes the route was
  received with and on the neighbor it came from, also where the
  announcement to an eBGP neighbor drops the MED (match metric) and where
  the map matches that neighbor (match peer);
- the map's sets apply to what is announced: P goes while the condition
  is met, it stays out while it is not met.

r1 runs mgmtd, zebra and bgpd --model, its BGP comes from the test. r2
(AS 65002) sends r1 A and B, and P and R where a test says so. r3
(AS 65003) receives. The condition is A.
"""

import json
import time

import pytest
from lib.mgmt_edit import config_loads_ok, edits_ok, native_edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1 = "192.0.2.1"
R2 = "192.0.2.2"
R3 = "192.0.2.3"
A = "203.0.113.0/24"
B = "203.0.114.0/24"
P = "203.0.115.0/24"
R = "203.0.116.0/24"

RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
FAMILY = BGP + "/neighbor[address='%s']/address-family/ipv4-unicast"
COND = FAMILY + "/conditional-advertisement"
EXPORT = FAMILY + "/export-route-map"
NETWORK = BGP + "/address-family/ipv4-unicast/network[prefix='%s']"

# The scan of the condition runs every 240 seconds unless a step says else.
LONG = 240

INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "conditional-advertisement-interval": LONG,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": address,
            "remote-as": remote,
            "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
        }
        for address, remote in ((R2, 65002), (R3, 65003))
    ],
}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 to r3 with bgpd --model, on s1."
    tgen = Topogen({"s1": ("r1", "r2", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2", "r3"):
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def prefix_list(name, *prefixes):
    "The IPv4 prefix-list name, permitting prefixes."
    entries = [
        {"sequence": 5 * (i + 1), "action": "permit", "ipv4-prefix": prefix}
        for i, prefix in enumerate(prefixes)
    ]
    return {"type": "ipv4", "name": name, "entry": entries}


def match_plist(name):
    return {
        "condition": "frr-route-map:ipv4-prefix-list",
        "rmap-match-condition": {"list-name": name},
    }


def match_metric(value):
    return {
        "condition": "frr-route-map:match-metric",
        "rmap-match-condition": {"metric": value},
    }


def match_peer(address):
    return {
        "condition": "frr-bgp-route-map:peer",
        "rmap-match-condition": {"frr-bgp-route-map:peer-ipv4-address": address},
    }


def community(value):
    return {
        "action": "frr-bgp-route-map:set-community",
        "rmap-set-action": {"frr-bgp-route-map:community-string": value},
    }


def metric(value):
    return {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": value}}


def permit(name, matches, sets=()):
    "Route-map name: entry 10 permits what all of matches match, with sets."
    entry = {"sequence": 10, "action": "permit"}
    if matches:
        entry["match-condition"] = list(matches)
    if sets:
        entry["set-action"] = list(sets)
    return {"name": name, "entry": [entry]}


def deny_then_permit(name, plist_name):
    "Route-map name: what plist_name matches is denied, the rest permitted."
    return {
        "name": name,
        "entry": [
            {
                "sequence": 10,
                "action": "deny",
                "match-condition": [match_plist(plist_name)],
            },
            {"sequence": 20, "action": "permit"},
        ],
    }


def policy(maps, plists):
    data = {"frr-route-map:lib": {"route-map": maps}}
    if plists:
        data["frr-filter:lib"] = {"prefix-list": plists}
    return data


def instance(data):
    "data merged into the BGP instance."
    return {
        "frr-services:services": {"l3vpn": [{"name": "default", "frr-bgp:bgp": data}]}
    }


def neighbor_r3(admin=None, export=None, condition=None):
    """r1's neighbor r3: its admin-state, its export route-map, and its
    conditional advertisement of ADV under COND with condition."""
    data = {"address": R3}
    if admin:
        data["admin-state"] = admin
    af = {}
    if export:
        af["export-route-map"] = export
    if condition:
        af["conditional-advertisement"] = {
            "advertise-route-map": "ADV",
            "condition": condition,
            "condition-route-map": "COND",
        }
    if af:
        data["address-family"] = {"ipv4-unicast": af}
    return {"neighbor": [data]}


def merge(router, *parts):
    data = {}
    for part in parts:
        for key, value in part.items():
            assert key not in data, "two parts of one commit set %s" % key
            data[key] = value
    native_edit_ok(router, "merge", "/", data)


def remove(router, *xpaths):
    for xpath in xpaths:
        native_edit_ok(router, "remove", xpath)


def r2_networks(tgen, *prefixes, route_map=None):
    "r2 originates prefixes, with route_map where given."
    nets = [{"prefix": prefix} for prefix in prefixes]
    if route_map:
        for net in nets:
            net["route-map"] = route_map
    net = {"ipv4-unicast": {"network": nets}}
    edits_ok(
        tgen.gears["r2"], [("merge", BGP, {"frr-bgp:bgp": {"address-family": net}})]
    )


def r2_no_networks(tgen, *prefixes):
    "r2 no longer originates prefixes."
    edits_ok(
        tgen.gears["r2"], [("remove", NETWORK % prefix, None) for prefix in prefixes]
    )


def neighbor_state(router, address):
    out = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))
    assert address in out, "%s has no neighbor %s: %s" % (router.name, address, out)
    return out[address].get("bgpState")


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_down(router, address):
    state = neighbor_state(router, address)
    return None if state != "Established" else "%s: %s is up" % (router.name, address)


def wait_down(router, address):
    result = _wait_down(router, address)
    assert result is None, result


def prefixes(router):
    "The prefixes of router's IPv4 unicast table that have a best path."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    assert "routes" in out, "no IPv4 unicast table in %s: %s" % (router.name, out)
    return {
        prefix
        for prefix, paths in out["routes"].items()
        if any(path.get("bestpath") is True for path in paths)
    }


def prefixes_differ(router, want):
    got = prefixes(router)
    return None if got == want else "%s holds %s, not %s" % (router.name, got, want)


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_prefixes(router, want):
    return prefixes_differ(router, want)


def wait_prefixes(router, want, holds=0):
    """router holds the prefixes want, within the wait of a step, and
    still after holds seconds."""
    result = _wait_prefixes(router, want)
    assert result is None, result
    end = time.time() + holds
    while time.time() < end:
        result = prefixes_differ(router, want)
        assert result is None, "after %s: %s" % (want, result)
        time.sleep(0.5)


def attributes(router, prefix):
    """The community and MED of the best path of prefix in router, None
    where the path has none; None without a best path."""
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix))
    best = [path for path in out.get("paths", []) if path.get("bestpath")]
    if not best:
        return None
    return {
        "community": best[0].get("community", {}).get("string"),
        "med": best[0].get("metric"),
    }


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_attributes(router, prefix, want):
    got = attributes(router, prefix)
    if got is None:
        return "%s has no best path of %s" % (router.name, prefix)
    wrong = {key: got[key] for key in want if got[key] != want[key]}
    if not wrong:
        return None
    return "%s: %s carries %s, not %s" % (router.name, prefix, wrong, want)


def wait_attributes(router, prefix, **want):
    "The best path of prefix in router carries want, within the wait of a step."
    result = _wait_attributes(router, prefix, want)
    assert result is None, result


def cleanup(tgen, plists):
    "No binding of r3 left, the maps and plists removed, r3 gets A and B."
    r1 = tgen.gears["r1"]
    merge(r1, instance({"conditional-advertisement-interval": LONG}))
    remove(r1, COND % R3)
    remove(
        r1,
        RMAP + "/route-map[name='ADV']",
        RMAP + "/route-map[name='COND']",
        *[FILTER + "/prefix-list[type='ipv4'][name='%s']" % name for name in plists]
    )
    wait_prefixes(tgen.gears["r3"], {A, B})


def test_sessions(tgen):
    "r1's neighbors come up: r1 and r3 get A and B."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2", "r3"):
        config_loads_ok(tgen.gears[name])
    edits_ok(tgen.gears["r1"], [("replace", BGP, {"frr-bgp:bgp": INSTANCE})])
    for name in ("r1", "r3"):
        wait_prefixes(tgen.gears[name], {A, B})


def test_never_evaluated(tgen):
    """The advertise-map ADV of r3 selects P and B and sets a community.
    Configured while r3 is down, its condition is not evaluated until the
    next scan, 240 seconds later: r3 comes up, r2 then sends P and R
    (in one UPDATE), and r3 gets R and B as the export route-map has
    them, not P. With a scan every 5 seconds the condition is met (P and
    B go with the community) and, without A, not met (P and B stay out)."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    merge(
        r1,
        policy(
            [
                permit("ADV", [match_plist("PPB")], [community("65000:1")]),
                permit("COND", [match_plist("PA")]),
                deny_then_permit("EXP", "PP"),
            ],
            [prefix_list("PPB", P, B), prefix_list("PA", A), prefix_list("PP", P)],
        ),
        instance(neighbor_r3(admin="disable", export="EXP", condition="exist")),
    )
    configured = time.time()
    wait_down(r1, R3)

    # r3 comes up: the full table, before any scan saw r3
    merge(r1, instance(neighbor_r3(admin="enable")))
    wait_prefixes(r3, {A, B})
    wait_attributes(r3, B, community=None)

    # P and R learned after it, before the next scan
    r2_networks(tgen, P, R)
    wait_prefixes(r1, {A, B, P, R})
    wait_prefixes(r3, {A, B, R}, holds=3)
    wait_attributes(r3, B, community=None)
    elapsed = time.time() - configured
    assert elapsed < LONG - 30, (
        "%d seconds since the binding: a scan may have evaluated the condition"
        % elapsed
    )

    # met
    merge(r1, instance({"conditional-advertisement-interval": 5}))
    wait_attributes(r3, P, community="65000:1")
    wait_attributes(r3, B, community="65000:1")
    wait_attributes(r3, R, community=None)

    # not met
    r2_no_networks(tgen, A)
    wait_prefixes(r3, {R}, holds=3)
    r2_networks(tgen, A)
    wait_prefixes(r3, {A, B, P, R})
    wait_attributes(r3, P, community="65000:1")

    remove(r1, EXPORT % R3, RMAP + "/route-map[name='EXP']")
    r2_no_networks(tgen, P, R)
    cleanup(tgen, ("PPB", "PA", "PP"))


def test_match_metric(tgen):
    """r2 sends P with MED 80. ADV selects MED 80 and sets a community,
    the export route-map of r3 denies P. The announcement to r3, an eBGP
    neighbor, drops the MED, the map still decides on 80: while the
    condition is met r3 gets P with the community and no MED, while it is
    not met (A gone, no export route-map) P stays out."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]
    merge(r2, policy([permit("MED80", [], [metric(80)])], []))
    r2_networks(tgen, P, route_map="MED80")
    wait_attributes(r1, P, med=80)
    merge(
        r1,
        instance({"conditional-advertisement-interval": 5}),
        policy(
            [
                permit("ADV", [match_metric(80)], [community("65000:2")]),
                permit("COND", [match_plist("PA")]),
                deny_then_permit("EXP", "PP"),
            ],
            [prefix_list("PA", A), prefix_list("PP", P)],
        ),
    )
    merge(r1, instance(neighbor_r3(export="EXP", condition="exist")))

    # met
    wait_attributes(r3, P, community="65000:2", med=None)
    wait_attributes(r3, B, community=None)

    # not met, nothing else keeps P out
    remove(r1, EXPORT % R3)
    r2_no_networks(tgen, A)
    wait_prefixes(r3, {B}, holds=3)
    r2_networks(tgen, A)
    wait_attributes(r3, P, community="65000:2", med=None)

    remove(r1, RMAP + "/route-map[name='EXP']")
    r2_no_networks(tgen, P)
    remove(r2, RMAP + "/route-map[name='MED80']")
    cleanup(tgen, ("PA", "PP"))


def test_match_peer(tgen):
    """ADV selects P from the neighbor r2 (match peer 192.0.2.2) and sets
    a community, the export route-map of r3 denies P. While the condition
    is met r3 gets P with the community, while it is not met (the sense of
    the condition turned, no export route-map) P stays out."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    r2_networks(tgen, P)
    wait_prefixes(r1, {A, B, P})
    merge(
        r1,
        instance({"conditional-advertisement-interval": 5}),
        policy(
            [
                permit(
                    "ADV", [match_plist("PP"), match_peer(R2)], [community("65000:3")]
                ),
                permit("COND", [match_plist("PA")]),
                deny_then_permit("EXP", "PP"),
            ],
            [prefix_list("PA", A), prefix_list("PP", P)],
        ),
    )
    merge(r1, instance(neighbor_r3(export="EXP", condition="exist")))

    # met
    wait_attributes(r3, P, community="65000:3")
    wait_attributes(r3, A, community=None)

    # not met, nothing else keeps P out
    remove(r1, EXPORT % R3)
    merge(r1, instance(neighbor_r3(condition="non-exist")))
    wait_prefixes(r3, {A, B}, holds=3)
    merge(r1, instance(neighbor_r3(condition="exist")))
    wait_attributes(r3, P, community="65000:3")

    remove(r1, RMAP + "/route-map[name='EXP']")
    r2_no_networks(tgen, P)
    cleanup(tgen, ("PA", "PP"))


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
