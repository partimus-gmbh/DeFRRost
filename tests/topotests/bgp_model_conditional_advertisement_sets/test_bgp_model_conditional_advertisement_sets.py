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
  a next hop beside next-hop-self, a next hop off the shared subnet, also
  without an export route-map (as for an unsuppress-map).

r1 runs mgmtd, zebra and bgpd --model, its BGP comes from the test. r2
(AS 65002) sends r1 A and B, and A6 and B6 over IPv6, r3 (AS 65003)
receives the conditional advertisement of B (of B6 over IPv6). r3 also
holds 198.51.100.3/24 and 2001:db8:99::3/64, subnets r1 is not on. r4
and r5 are route-reflector clients of r1 in its AS: r4 sends C, r5
receives the conditional advertisement of C (reflected) and of B (not
reflected). The condition is A (A6 over IPv6).

The scan of the condition runs every 240 seconds, longer than a step
waits, except in the steps where A comes and goes.
"""

import json
import re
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
R1_V6 = "2001:db8:1::1"
R2_V6 = "2001:db8:1::2"
R3_V6 = "2001:db8:1::3"
OFF_LINK = "198.51.100.1"
OFF_LINK_V6 = "2001:db8:99::1"
A = "203.0.113.0/24"
B = "203.0.114.0/24"
C = "203.0.120.0/24"
ALL = {A, B, C}
AGGREGATE = "203.0.112.0/22"
A6 = "2001:db8:a::/48"
B6 = "2001:db8:b::/48"

RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
FAMILY = BGP + "/neighbor[address='%s']/address-family/ipv4-unicast"
FAMILY_V6 = BGP + "/neighbor[address='%s']/address-family/ipv6-unicast"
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
    ]
    + [
        {
            "address": address,
            "remote-as": remote,
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv6-unicast": {"admin-state": "enable"},
            },
        }
        for address, remote in ((R2_V6, 65002), (R3_V6, 65003))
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


def ip(prefix):
    "ipv4 or ipv6, the family of prefix."
    return "ipv6" if ":" in prefix else "ipv4"


def prefix_list(name, *prefixes):
    "The prefix-list name of the family of prefixes, permitting them."
    entries = [
        {"sequence": 5 * (i + 1), "action": "permit", ip(prefix) + "-prefix": prefix}
        for i, prefix in enumerate(prefixes)
    ]
    return {"type": ip(prefixes[0]), "name": name, "entry": entries}


def route_map(name, plist_name, *sets, afi="ipv4"):
    """Route-map name: entry 10 permits what the prefix-list plist_name of
    the family afi matches, with the set actions sets."""
    condition = {
        "condition": "frr-route-map:%s-prefix-list" % afi,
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


def next_hop_v6(address):
    return {
        "action": "frr-bgp-route-map:ipv6-nexthop-global",
        "rmap-set-action": {"frr-bgp-route-map:ipv6-address": address},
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


def family(address, data, afi="ipv4"):
    "data as the unicast family afi of r1's neighbor address."
    data = {afi + "-unicast": data}
    return instance({"neighbor": [{"address": address, "address-family": data}]})


def conditional(address, advertise, afi="ipv4", cond="COND"):
    """The conditional advertisement of neighbor address in the family afi:
    advertise while the condition route-map cond matches a route."""
    pair = {
        "advertise-route-map": advertise,
        "condition": "exist",
        "condition-route-map": cond,
    }
    return family(address, {"conditional-advertisement": pair}, afi)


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


def prefixes(router, afi="ipv4"):
    "The prefixes of router's unicast table of the family afi that have a best path."
    out = json.loads(router.vtysh_cmd("show bgp %s unicast json" % afi))
    assert "routes" in out, "no %s unicast table in %s: %s" % (afi, router.name, out)
    return {
        prefix
        for prefix, paths in out["routes"].items()
        if any(path.get("bestpath") is True for path in paths)
    }


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_prefixes(router, want, afi):
    got = prefixes(router, afi)
    return None if got == want else "%s holds %s, not %s" % (router.name, got, want)


def wait_prefixes(router, want, afi="ipv4"):
    "router holds the prefixes want of the family afi, within the wait of a step."
    result = _wait_prefixes(router, want, afi)
    assert result is None, result


def attributes(router, prefix):
    """The community, MED, next hop and AS_PATH of the best path of prefix
    in router, None where the path has none; None without a best path."""
    out = json.loads(
        router.vtysh_cmd("show bgp %s unicast %s json" % (ip(prefix), prefix))
    )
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
    wait_prefixes(tgen.gears["r3"], {A6, B6}, "ipv6")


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


def next_hop_off_link(tgen, afi, neighbor, b, a, nexthop, set_action, own):
    """The steps of test_next_hop_off_link in the family afi: r3's session
    neighbor, the conditional prefix b, the condition prefix a."""
    r3 = tgen.gears["r3"]
    v4 = afi == "ipv4"
    cond = FAMILY % neighbor if v4 else FAMILY_V6 % neighbor
    others = {A, C} if v4 else {A6}
    merge(
        tgen,
        policy(
            [
                route_map("ADV", "PB", set_action(nexthop), afi=afi),
                route_map("COND", "PA", afi=afi),
            ],
            [prefix_list("PB", b), prefix_list("PA", a)],
        ),
    )
    wait_attributes(r3, b, nexthop=own)
    merge(tgen, conditional(neighbor, "ADV", afi))
    wait_attributes(r3, b, holds=3, nexthop=nexthop)

    # the condition not met: b is not sent
    data = {"conditional-advertisement": {"condition": "non-exist"}}
    merge(tgen, family(neighbor, data, afi))
    wait_prefixes(r3, others, afi)
    data = {"conditional-advertisement": {"condition": "exist"}}
    merge(tgen, family(neighbor, data, afi))
    wait_attributes(r3, b, nexthop=nexthop)

    # removed: b goes as the export policy has it
    remove(tgen, cond + "/conditional-advertisement")
    wait_attributes(r3, b, holds=3, nexthop=own)
    remove(
        tgen,
        RMAP + "/route-map[name='ADV']",
        RMAP + "/route-map[name='COND']",
        FILTER + "/prefix-list[type='%s'][name='PB']" % afi,
        FILTER + "/prefix-list[type='%s'][name='PA']" % afi,
    )
    wait_prefixes(r3, others | {b}, afi)


def test_next_hop_off_link(tgen):
    """r3's advertise-map sets a next hop on B that r1 shares no subnet
    with, and r3 has no export route-map: r3 gets B with it. Without the
    conditional advertisement r3 gets B with r2's next hop, on the subnet
    r3 shares with r1 and r2; while the condition is not met, not at all."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    next_hop_off_link(tgen, "ipv4", R3, B, A, OFF_LINK, next_hop, R2)


def test_next_hop_off_link_v6(tgen):
    "test_next_hop_off_link over IPv6, with B6 and A6."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    next_hop_off_link(tgen, "ipv6", R3_V6, B6, A6, OFF_LINK_V6, next_hop_v6, R2_V6)


def test_unsuppress_next_hop_off_link(tgen):
    """r1 aggregates A and B summary-only. r3's unsuppress-map sends B with
    a next hop r1 shares no subnet with, and r3 has no export route-map:
    r3 gets B with it, the aggregate, and not A."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r3 = tgen.gears["r3"]
    aggregate = {"prefix": AGGREGATE, "summary-only": True}
    merge(
        tgen,
        policy(
            [route_map("UNSUPPRESS", "PB", next_hop(OFF_LINK))],
            [prefix_list("PB", B)],
        ),
    )
    merge(
        tgen, instance({"address-family": {"ipv4-unicast": {"aggregate": [aggregate]}}})
    )
    wait_prefixes(r3, {AGGREGATE, C})
    merge(tgen, family(R3, {"unsuppress-route-map": "UNSUPPRESS"}))
    wait_prefixes(r3, {AGGREGATE, B, C})
    wait_attributes(r3, B, holds=3, nexthop=OFF_LINK)

    remove(tgen, FAMILY % R3 + "/unsuppress-route-map")
    wait_prefixes(r3, {AGGREGATE, C})
    remove(
        tgen,
        BGP + "/address-family/ipv4-unicast/aggregate[prefix='%s']" % AGGREGATE,
        RMAP + "/route-map[name='UNSUPPRESS']",
        FILTER + "/prefix-list[type='ipv4'][name='PB']",
    )
    wait_prefixes(r3, ALL)


def permit_all(name):
    return {"name": name, "entry": [{"sequence": 10, "action": "permit"}]}


def next_hop_set(router, prefix):
    "None if the best path of prefix in router has a next hop, else why not."
    got = attributes(router, prefix)
    if got is None:
        return "%s has no best path of %s" % (router.name, prefix)
    if got["nexthop"] in (None, "0.0.0.0", "::"):
        return "%s: %s has the next hop %s" % (router.name, prefix, got["nexthop"])
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_next_hop_set(router, prefix):
    return next_hop_set(router, prefix)


def default_next_hop(tgen, router, neighbor, afi, binding, own):
    """r1 sends router (its session neighbor) the default route of the
    family afi with a default-originate route-map that matches A (A6) and
    sets a next hop r1 shares no subnet with, beside the policy binding
    ("export", "unsuppress", "advertise" or None) of the same neighbor.
    None if router gets the default with the next hop own, or with some
    next hop where own is None (and still has it a little later), else
    what it got."""
    v4 = afi == "ipv4"
    default = "0.0.0.0/0" if v4 else "::/0"
    held = prefixes(router, afi)
    set_action = next_hop(OFF_LINK) if v4 else next_hop_v6(OFF_LINK_V6)
    maps = [route_map("DEF", "PD", set_action, afi=afi)]
    plists = [prefix_list("PD", A if v4 else A6)]
    data = {"default-originate": {"enabled": True, "route-map": "DEF"}}
    if binding == "export":
        maps.append(permit_all("BIND"))
        data["export-route-map"] = "BIND"
    elif binding == "unsuppress":
        maps.append(permit_all("BIND"))
        data["unsuppress-route-map"] = "BIND"
    elif binding == "advertise":
        maps += [permit_all("BIND"), route_map("COND", "PA", afi=afi)]
        plists.append(prefix_list("PA", A if v4 else A6))
        data["conditional-advertisement"] = {
            "advertise-route-map": "BIND",
            "condition": "exist",
            "condition-route-map": "COND",
        }
    merge(tgen, policy(maps, plists), family(neighbor, data, afi))
    if own is None:
        result = _wait_next_hop_set(router, default)
        if result is None:
            time.sleep(3)
            result = next_hop_set(router, default)
    else:
        result = _wait_attributes(router, default, {"nexthop": own})
        if result is None:
            time.sleep(3)
            result = differs(router, default, {"nexthop": own})

    xpath = (FAMILY if v4 else FAMILY_V6) % neighbor
    remove(tgen, *[xpath + "/" + leaf for leaf in data])
    wait_prefixes(router, held, afi)
    remove(
        tgen,
        *[RMAP + "/route-map[name='%s']" % m["name"] for m in maps],
        *[
            FILTER + "/prefix-list[type='%s'][name='%s']" % (afi, p["name"])
            for p in plists
        ],
    )
    if result is None:
        return None
    return "%s %s binding %s: %s" % (neighbor, afi, binding, result)


def test_default_originate_next_hop(tgen):
    """The default r1 originates with a route-map that sets a next hop
    comes with a next hop: to r5, its iBGP neighbor, and to r3, its eBGP
    neighbor, with no policy binding, an export route-map, an
    unsuppress-map or an advertise-map, over IPv4 and IPv6. Over IPv4 the
    next hop is r1, the route-map's is reset as for next-hop-self."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r3, r5 = tgen.gears["r3"], tgen.gears["r5"]
    cases = [(r5, R5, "ipv4", None, "192.0.2.1")]
    for binding in (None, "export", "unsuppress", "advertise"):
        cases.append((r3, R3, "ipv4", binding, "192.0.2.1"))
        cases.append((r3, R3_V6, "ipv6", binding, None))
    failures = [default_next_hop(tgen, *case) for case in cases]
    failures = [failure for failure in failures if failure]
    assert not failures, "\n".join(failures)


def attribute_count(router):
    "The number of BGP attributes router holds."
    out = router.vtysh_cmd("show bgp memory")
    match = re.search(r"(\d+) BGP attributes", out)
    assert match, "no attribute count in %s" % out
    return int(match.group(1))


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_attribute_count(router, want):
    got = attribute_count(router)
    return (
        None
        if got == want
        else "%s holds %s attributes, not %s"
        % (
            router.name,
            got,
            want,
        )
    )


def test_default_originate_releases_attributes(tgen):
    """r1 originates the default for r5 with a route-map that matches A and
    sets a MED, five MEDs one after the other. Once the default-originate
    is gone again r1 holds as many attributes as before: none of the
    defaults it made stays behind."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r5 = tgen.gears["r1"], tgen.gears["r5"]
    held = prefixes(r5)
    before = attribute_count(r1)
    for med in range(1, 6):
        merge(
            tgen,
            policy(
                [route_map("DEF", "PD", metric(med))],
                [prefix_list("PD", A)],
            ),
            family(R5, {"default-originate": {"enabled": True, "route-map": "DEF"}}),
        )
        wait_attributes(r5, "0.0.0.0/0", med=med)
    remove(tgen, FAMILY % R5 + "/default-originate")
    wait_prefixes(r5, held)
    remove(
        tgen,
        RMAP + "/route-map[name='DEF']",
        FILTER + "/prefix-list[type='ipv4'][name='PD']",
    )
    result = _wait_attribute_count(r1, before)
    assert result is None, result


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
