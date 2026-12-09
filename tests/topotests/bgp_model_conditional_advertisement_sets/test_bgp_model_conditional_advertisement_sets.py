#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The set clauses of an advertise-map in bgpd --model. While the condition
is met, they apply to a selected route that the map permits wherever that
route is announced to the neighbor, under the limits an export route-map
of that neighbor has:

- an ordinary update of the route (a new best path) carries them, not only
  the scan of the condition;
- a reflected route keeps its attributes unless
  route-reflection/apply-outbound-set-actions is true;
- what an export route-map keeps towards an eBGP neighbor is kept: a MED,
  a next hop beside next-hop-self.

r1 runs mgmtd, zebra and bgpd --model, its BGP comes from the test. r2
(AS 65002) sends r1 A and B, r3 (AS 65003) receives the conditional
advertisement of B. r4 and r5 are route-reflector clients of r1 in its AS:
r4 sends C, r5 receives the conditional advertisement of C (reflected) and
of B (not reflected). The condition is A.

The scan of the condition runs every 240 seconds, longer than a step
waits, except in the steps where A comes and goes.
"""

import json
import time

import pytest
from lib.mgmt_edit import config_loads_ok, edits_ok, native_edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R2 = "192.0.2.2"
R3 = "192.0.2.3"
R4 = "192.0.2.4"
R5 = "192.0.2.5"
A = "203.0.113.0/24"
B = "203.0.114.0/24"
C = "203.0.120.0/24"
ALL = {A, B, C}

RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
FAMILY = BGP + "/neighbor[address='%s']/address-family/ipv4-unicast"
COND = FAMILY + "/conditional-advertisement"
OUTBOUND = BGP + "/route-reflection/apply-outbound-set-actions"

INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "conditional-advertisement-interval": 240,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": address,
            "remote-as": remote,
            "address-family": {"ipv4-unicast": family},
        }
        for address, remote, family in (
            (R2, 65002, {"admin-state": "enable"}),
            (R3, 65003, {"admin-state": "enable"}),
            (R4, 65001, {"admin-state": "enable", "route-reflector-client": True}),
            (R5, 65001, {"admin-state": "enable", "route-reflector-client": True}),
        )
    ],
}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 to r5 with bgpd --model, on s1."
    tgen = Topogen({"s1": ("r1", "r2", "r3", "r4", "r5")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2", "r3", "r4", "r5"):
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


def route_map(name, plist_name, *sets):
    """Route-map name: entry 10 permits what the IPv4 prefix-list plist_name
    matches, with the set actions sets."""
    condition = {
        "condition": "frr-route-map:ipv4-prefix-list",
        "rmap-match-condition": {"list-name": plist_name},
    }
    entry = {"sequence": 10, "action": "permit", "match-condition": [condition]}
    if sets:
        entry["set-action"] = list(sets)
    return {"name": name, "entry": [entry]}


def community(value):
    return {
        "action": "frr-bgp-route-map:set-community",
        "rmap-set-action": {"frr-bgp-route-map:community-string": value},
    }


def metric(value):
    return {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": value}}


def next_hop(address):
    return {
        "action": "frr-route-map:ipv4-next-hop",
        "rmap-set-action": {"ipv4-address": address},
    }


def instance(data):
    "data merged into r1's BGP instance."
    return {
        "frr-services:services": {"l3vpn": [{"name": "default", "frr-bgp:bgp": data}]}
    }


def outbound(r1, value):
    "route-reflection/apply-outbound-set-actions of r1 set to value."
    data = instance({"route-reflection": {"apply-outbound-set-actions": value}})
    native_edit_ok(r1, "merge", "/", data)


def family(address, data):
    "data as the IPv4 unicast of r1's neighbor address."
    return instance(
        {"neighbor": [{"address": address, "address-family": {"ipv4-unicast": data}}]}
    )


def conditional(address, advertise):
    "The conditional advertisement of neighbor address: advertise while A is there."
    pair = {
        "advertise-route-map": advertise,
        "condition": "exist",
        "condition-route-map": "COND",
    }
    return family(address, {"conditional-advertisement": pair})


def policy(maps, plists):
    return {
        "frr-route-map:lib": {"route-map": maps},
        "frr-filter:lib": {"prefix-list": plists},
    }


def merge(tgen, *parts):
    data = {}
    for part in parts:
        for key, value in part.items():
            assert key not in data, "two parts of one commit set %s" % key
            data[key] = value
    native_edit_ok(tgen.gears["r1"], "merge", "/", data)


def remove(tgen, *xpaths):
    for xpath in xpaths:
        native_edit_ok(tgen.gears["r1"], "remove", xpath)


def interval(tgen, seconds):
    "The period of the scan of the condition."
    merge(tgen, instance({"conditional-advertisement-interval": seconds}))


def r2_network(tgen, prefix, present):
    "r2 originates prefix, or no longer."
    if present:
        net = {"ipv4-unicast": {"network": [{"prefix": prefix}]}}
        edits = [("merge", BGP, {"frr-bgp:bgp": {"address-family": net}})]
    else:
        xpath = BGP + "/address-family/ipv4-unicast/network[prefix='%s']" % prefix
        edits = [("remove", xpath, None)]
    edits_ok(tgen.gears["r2"], edits)


def r2_prepend(tgen, on):
    "r2's network B with the route-map PREPEND (one more 65002), or without."
    xpath = BGP + "/address-family/ipv4-unicast/network[prefix='%s']/route-map" % B
    if on:
        net = {"ipv4-unicast": {"network": [{"prefix": B, "route-map": "PREPEND"}]}}
        edits = [("merge", BGP, {"frr-bgp:bgp": {"address-family": net}})]
    else:
        edits = [("remove", xpath, None)]
    edits_ok(tgen.gears["r2"], edits)


def prefixes(router):
    "The prefixes of router's IPv4 unicast table that have a best path."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    assert "routes" in out, "no IPv4 unicast table in %s: %s" % (router.name, out)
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


def attributes(router, prefix):
    """The community, MED, next hop and AS_PATH of the best path of prefix
    in router, None where the path has none; None without a best path."""
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix))
    best = [path for path in out.get("paths", []) if path.get("bestpath")]
    if not best:
        return None
    path = best[0]
    nexthops = path.get("nexthops") or [{}]
    return {
        "community": path.get("community", {}).get("string"),
        "med": path.get("metric"),
        "nexthop": nexthops[0].get("ip"),
        "aspath": path.get("aspath", {}).get("string"),
    }


def differs(router, prefix, want):
    got = attributes(router, prefix)
    if got is None:
        return "%s has no best path of %s" % (router.name, prefix)
    wrong = {key: got[key] for key in want if got[key] != want[key]}
    if not wrong:
        return None
    return "%s: %s carries %s, not %s" % (router.name, prefix, wrong, want)


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_attributes(router, prefix, want):
    return differs(router, prefix, want)


def wait_attributes(router, prefix, holds=0, **want):
    """The best path of prefix in router carries want (community, med,
    nexthop, aspath; None for none), within the wait of a step, and still
    after holds seconds."""
    result = _wait_attributes(router, prefix, want)
    assert result is None, result
    if holds:
        end = time.time() + holds
        while time.time() < end:
            result = differs(router, prefix, want)
            assert result is None, "after %s: %s" % (want, result)
            time.sleep(0.5)


def test_sessions(tgen):
    "r1's neighbors come up: r3 and r5 get A, B and C."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2", "r3", "r4", "r5"):
        config_loads_ok(tgen.gears[name])
    edits_ok(tgen.gears["r1"], [("replace", BGP, {"frr-bgp:bgp": INSTANCE})])
    for name in ("r1", "r3", "r5"):
        wait_prefixes(tgen.gears[name], ALL)


def test_every_announcement(tgen):
    """r3's advertise-map ADV sets a community on B while A is there: a new
    best path of B at r1 reaches r3 with it, without waiting for a scan.
    An edit of the set clause, the sense of the condition, A going and
    coming back, and the removal of the conditional advertisement."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r3 = tgen.gears["r3"]
    merge(
        tgen,
        policy(
            [route_map("ADV", "PB", community("65000:1")), route_map("COND", "PA")],
            [prefix_list("PB", B), prefix_list("PA", A)],
        ),
        conditional(R3, "ADV"),
    )
    wait_attributes(r3, B, community="65000:1", aspath="65001 65002")

    # a new best path of B: an ordinary update, no scan
    r2_prepend(tgen, True)
    wait_attributes(r3, B, holds=3, community="65000:1", aspath="65001 65002 65002")
    r2_prepend(tgen, False)
    wait_attributes(r3, B, holds=3, community="65000:1", aspath="65001 65002")

    # an edit of the set clause
    merge(tgen, policy([route_map("ADV", "PB", community("65000:2"))], []))
    wait_attributes(r3, B, community="65000:2")

    # the sense of the condition
    merge(tgen, family(R3, {"conditional-advertisement": {"condition": "non-exist"}}))
    wait_prefixes(r3, {A, C})
    merge(tgen, family(R3, {"conditional-advertisement": {"condition": "exist"}}))
    wait_attributes(r3, B, community="65000:2")

    # the condition read from the routes
    interval(tgen, 5)
    r2_network(tgen, A, False)
    wait_prefixes(r3, {C})
    r2_network(tgen, A, True)
    wait_attributes(r3, B, community="65000:2", aspath="65001 65002")
    interval(tgen, 240)

    # removed: B goes as the export policy has it
    remove(tgen, COND % R3)
    wait_attributes(r3, B, holds=3, community=None)
    wait_prefixes(r3, ALL)
    remove(
        tgen,
        RMAP + "/route-map[name='ADV']",
        RMAP + "/route-map[name='COND']",
        FILTER + "/prefix-list[type='ipv4'][name='PB']",
        FILTER + "/prefix-list[type='ipv4'][name='PA']",
    )


def test_reflected_route(tgen):
    """r5's advertise-map sets a community on C, reflected from r4, and on
    B, from r2: B carries it whatever apply-outbound-set-actions says, C
    only while it is true."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r5 = tgen.gears["r5"]
    merge(
        tgen,
        policy(
            [route_map("ADV", "PBC", community("65000:3")), route_map("COND", "PA")],
            [prefix_list("PBC", C, B), prefix_list("PA", A)],
        ),
        conditional(R5, "ADV"),
    )
    wait_attributes(r5, B, community="65000:3")
    wait_attributes(r5, C, holds=3, community=None, nexthop=R4)

    outbound(r1, True)
    wait_attributes(r5, C, community="65000:3")
    outbound(r1, False)
    wait_attributes(r5, C, holds=3, community=None)
    wait_attributes(r5, B, community="65000:3")
    outbound(r1, True)
    wait_attributes(r5, C, community="65000:3")
    remove(tgen, OUTBOUND)
    wait_attributes(r5, C, holds=3, community=None)
    wait_attributes(r5, B, community="65000:3")

    remove(tgen, COND % R5)
    wait_attributes(r5, B, community=None)
    remove(
        tgen,
        RMAP + "/route-map[name='ADV']",
        RMAP + "/route-map[name='COND']",
        FILTER + "/prefix-list[type='ipv4'][name='PBC']",
        FILTER + "/prefix-list[type='ipv4'][name='PA']",
    )


def test_med_and_next_hop(tgen):
    """r3's advertise-map sets MED 77 and the next hop r4 on B, with
    next-hop-self on: r3 gets both, as from an export route-map. Without
    the conditional advertisement r3 gets B without a MED and with r1 as
    next hop."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r3 = tgen.gears["r3"]
    merge(
        tgen,
        policy(
            [
                route_map("ADV", "PB", metric(77), next_hop(R4)),
                route_map("COND", "PA"),
            ],
            [prefix_list("PB", B), prefix_list("PA", A)],
        ),
        family(R3, {"next-hop-self": {"enabled": True}}),
    )
    wait_attributes(r3, B, med=None, nexthop="192.0.2.1")
    merge(tgen, conditional(R3, "ADV"))
    wait_attributes(r3, B, holds=3, med=77, nexthop=R4)

    # removed: B goes as the export policy has it
    remove(tgen, COND % R3)
    wait_attributes(r3, B, holds=3, med=None, nexthop="192.0.2.1")
    remove(
        tgen,
        FAMILY % R3 + "/next-hop-self",
        RMAP + "/route-map[name='ADV']",
        RMAP + "/route-map[name='COND']",
        FILTER + "/prefix-list[type='ipv4'][name='PB']",
        FILTER + "/prefix-list[type='ipv4'][name='PA']",
    )
    wait_prefixes(r3, ALL)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
