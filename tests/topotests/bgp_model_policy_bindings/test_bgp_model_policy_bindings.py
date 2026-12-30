#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policy bindings of a neighbor's address family in bgpd --model: each
binding with its route-map or list in one commit, an edit of the map or
list alone, and the binding's removal, all applied inside the commit
that carries them, without a session reset.

r1 runs mgmtd, zebra and bgpd --model. r2, r3 and r4 run one too.
r2 sends r1 203.0.113.0/24 and 203.0.114.0/24 with the AS path 65002,
203.0.115.0/24 with 65002 65002 65002, and 203.0.116.0/24 and
203.0.117.0/24 with 65002 65001, which r1 drops as a loop unless
allow-own-as takes them. r1 sends what it has to r3 and r4, which share
an update group: an outbound binding is r3's, r4 shows that the others
of the group keep what they had.

The route-maps and lists are not owned by the MD-CLI: the edits that put
a binding and its map or list into one commit go through mgmtd's native
frontend (lib.mgmt_edit.native_edit_ok), as an edit of the root.
"""

import json

import pytest
from lib.policy_statements import (
    POLICY,
    ROOT,
    as_path_list,
    at,
    at_prefix_list,
    at_statement,
    entry,
    policy,
    prefix_list,
    rebind,
    statement,
)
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
E = "203.0.116.0/24"
F = "203.0.117.0/24"
ABSENT = "198.51.100.0/24"
DEFAULT = "0.0.0.0/0"
AGGREGATE = "203.0.112.0/22"
ALL = {A, B, D}

BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
ROOTS = [ROOT, BGP]

INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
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


# The policy objects, as JSON of their modules.


def route_map(name, plist_name):
    "Route-map name: entry 10 permits what the IPv4 prefix-list plist_name matches."
    return policy(
        statement(name, entry(10, {"prefix-list": plist_name}), default="reject")
    )


def plist(name, prefix):
    "The prefix-list name of one prefix, or of a prefix and what lies below it."
    return policy(prefix_list(name, prefix))


def aslist(name, regex):
    "The AS path list name, permitting regex."
    return policy(as_path_list(name, (5, "permit", regex)))


def bgp(data):
    "data as the BGP of r1's vrf default."
    return {"frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": data}]}


def family(address, data):
    "data as the IPv4 unicast settings of neighbor address."
    return bgp(
        {"neighbor": [{"address": address, "address-family": {"ipv4-unicast": data}}]}
    )


def joined(*parts):
    "One tree of the JSON parts, merged module by module."
    tree = {}
    for part in parts:
        for module, data in part.items():
            if module == "frr-vrf:vrf":
                entry = tree.setdefault(module, [{"name": "default"}])[0]
                bgp_tree = entry.setdefault("frr-bgp:bgp", {})
                for key, value in data[0]["frr-bgp:bgp"].items():
                    if key == "neighbor":
                        bgp_tree.setdefault(key, []).extend(value)
                    else:
                        bgp_tree[key] = value
            else:
                for key, value in data.items():
                    tree.setdefault(module, {}).setdefault(key, []).extend(value)
    return tree


def leaf_xpath(address, leaf):
    "The xpath of leaf in the IPv4 unicast settings of neighbor address."
    return BGP + "/neighbor[address='%s']/address-family/ipv4-unicast/%s" % (
        address,
        leaf,
    )


def map_xpath(name):
    return at_statement(name)


def plist_xpath(name):
    return at_prefix_list(name)


def aslist_xpath(name):
    return at("as-path-list", name)


# What the routers hold.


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
    "router holds the prefixes want, within the wait of a commit."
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


def shared_update_group(r1):
    "r3 and r4 are peers of one update group of r1's IPv4 unicast."
    out = r1.vtysh_cmd("show bgp ipv4 unicast update-groups")
    groups = out.split("Update-group ")[1:]
    assert groups, "r1 has no update group: %s" % out
    assert any(R3 in group and R4 in group for group in groups), (
        "r3 and r4 are in no update group together: %s" % out
    )


def steps(tgen, commits):
    """The steps of a case: each commit (a callable that edits r1) with
    what routers hold after it, a dict router name to prefixes. No
    neighbor of r1 is reset in any step."""
    r1 = tgen.gears["r1"]
    before = established(r1)
    for commit, want in commits:
        commit(r1)
        for name, prefixes_wanted in want.items():
            wait_prefixes(tgen.gears[name], prefixes_wanted)
    assert established(r1) == before, "a session was reset: %s, then %s" % (
        before,
        established(r1),
    )


def merge(data):
    return lambda r1: native_edit_ok(r1, "merge", "/", data)


def write(data):
    "The lists of data in place of those of their names."
    edits = [
        ("replace", at(kind, held["name"]), {"frr-policy:%s" % kind: [held]})
        for kind, lists in data[POLICY].items()
        for held in lists
    ]
    return lambda r1: edits_ok(r1, edits)


def remove(*xpaths):
    def commit(r1):
        for xpath in xpaths:
            native_edit_ok(r1, "remove", xpath)

    return commit


def test_sessions(tgen):
    "r1's neighbors come up: r1 has r2's routes but the loops, r3 and r4 get them."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    for name in ("r1", "r2", "r3", "r4"):
        config_loads_ok(tgen.gears[name])
    edits_ok(r1, [("replace", BGP, {"frr-bgp:bgp": INSTANCE})])
    for name in ("r1", "r3", "r4"):
        wait_prefixes(tgen.gears[name], ALL)
    shared_update_group(r1)


def test_export_route_map(tgen):
    """r3's export route-map X and its prefix-list in one commit: r3 gets
    what X permits, r4 all. An edit of the list moves r3 alone, the
    removal gives r3 all again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    steps(
        tgen,
        [
            (
                merge(
                    joined(
                        route_map("X", "PX"),
                        plist("PX", A),
                        family(R3, {"export-policy": ["X"]}),
                    )
                ),
                {"r3": {A}, "r4": ALL},
            ),
            (write(plist("PX", B)), {"r3": {B}, "r4": ALL}),
            (remove(leaf_xpath(R3, "export-policy")), {"r3": ALL, "r4": ALL}),
            (remove(map_xpath("X"), plist_xpath("PX")), {"r3": ALL, "r4": ALL}),
        ],
    )


def inbound_case(tgen, leaf, objects, first, edit, second):
    """r2's leaf naming list L, with objects(L's first content) in one
    commit: r1 holds first. objects(edit) alone: second. The removal:
    all."""
    steps(
        tgen,
        [
            (merge(joined(objects, family(R2, {leaf: "L"}))), {"r1": first}),
            (write(edit), {"r1": second}),
            (remove(leaf_xpath(R2, leaf)), {"r1": ALL}),
        ],
    )


def outbound_case(tgen, leaf, objects, first, edit, second):
    """r3's leaf naming list L, with objects in one commit: r3 holds
    first, r4 all. edit alone: r3 holds second. The removal: all."""
    steps(
        tgen,
        [
            (
                merge(joined(objects, family(R3, {leaf: "L"}))),
                {"r3": first, "r4": ALL},
            ),
            (write(edit), {"r3": second, "r4": ALL}),
            (remove(leaf_xpath(R3, leaf)), {"r3": ALL, "r4": ALL}),
        ],
    )


def test_import_prefix_list(tgen):
    "r2's import prefix-list: r1 holds what it permits."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    inbound_case(
        tgen,
        "import-prefix-list",
        plist("L", A),
        {A},
        plist("L", B),
        {B},
    )
    native_edit_ok(tgen.gears["r1"], "remove", plist_xpath("L"))


def test_export_prefix_list(tgen):
    "r3's export prefix-list: r3 gets what it permits, r4 all."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    outbound_case(
        tgen,
        "export-prefix-list",
        plist("L", A),
        {A},
        plist("L", B),
        {B},
    )
    native_edit_ok(tgen.gears["r1"], "remove", plist_xpath("L"))


def test_import_prefix_range(tgen):
    "r2's import prefix-list of a prefix with all below it: r1 holds those."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    inbound_case(
        tgen,
        "import-prefix-list",
        plist("L", ("203.0.112.0/23", "orlonger")),
        {A},
        plist("L", ("203.0.114.0/23", "orlonger")),
        {B, D},
    )
    native_edit_ok(tgen.gears["r1"], "remove", plist_xpath("L"))


def test_export_prefix_range(tgen):
    "r3's export prefix-list of a prefix with all below it: r3 gets those."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    outbound_case(
        tgen,
        "export-prefix-list",
        plist("L", ("203.0.112.0/23", "orlonger")),
        {A},
        plist("L", ("203.0.114.0/23", "orlonger")),
        {B, D},
    )
    native_edit_ok(tgen.gears["r1"], "remove", plist_xpath("L"))


def test_import_as_path_list(tgen):
    "r2's import AS path list: r1 holds the routes whose AS path it permits."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    inbound_case(
        tgen,
        "import-as-path-list",
        aslist("L", "^65002$"),
        {A, B},
        aslist("L", "^65002 65002 65002$"),
        {D},
    )
    native_edit_ok(tgen.gears["r1"], "remove", aslist_xpath("L"))


def test_export_as_path_list(tgen):
    """r3's export AS path list: r3 gets the routes whose AS path (before
    r1's AS) it permits, r4 all."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    outbound_case(
        tgen,
        "export-as-path-list",
        aslist("L", "^65002$"),
        {A, B},
        aslist("L", "^65002 65002 65002$"),
        {D},
    )
    native_edit_ok(tgen.gears["r1"], "remove", aslist_xpath("L"))


def test_default_originate_route_map(tgen):
    """r3's default-originate sends r3 a default route. Its route-map O
    and O's prefix-list in one commit: while the list names no route r1
    has, r3 has no default route. An edit of the list moves it, the
    removal of the map sends it again. r4 never has one."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    originate = leaf_xpath(R3, "default-originate")
    with_default = ALL | {DEFAULT}
    steps(
        tgen,
        [
            (
                merge(family(R3, {"default-originate": {"enabled": True}})),
                {"r3": with_default, "r4": ALL},
            ),
            (
                merge(
                    joined(
                        route_map("O", "L"),
                        plist("L", ABSENT),
                        family(R3, {"default-originate": {"policy": ["O"]}}),
                    )
                ),
                {"r3": ALL, "r4": ALL},
            ),
            (write(plist("L", A)), {"r3": with_default, "r4": ALL}),
            (write(plist("L", ABSENT)), {"r3": ALL, "r4": ALL}),
            (remove(originate + "/policy"), {"r3": with_default, "r4": ALL}),
            (
                remove(originate, map_xpath("O"), plist_xpath("L")),
                {"r3": ALL, "r4": ALL},
            ),
        ],
    )


def test_allow_own_as_route_map(tgen):
    """r2's allow-own-as 1 lets r1 take the routes with its own AS. Its
    route-map O and O's prefix-list in one commit: r1 takes only the
    looped routes O permits. An edit of the list moves them, the removal
    of the map takes them all again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    steps(
        tgen,
        [
            (merge(family(R2, {"allow-own-as": 1})), {"r1": ALL | {E, F}}),
            (
                merge(
                    joined(
                        route_map("O", "L"),
                        plist("L", E),
                        family(R2, {"allow-own-as-policy": ["O"]}),
                    )
                ),
                {"r1": ALL | {E}},
            ),
            (write(plist("L", F)), {"r1": ALL | {F}}),
            (remove(leaf_xpath(R2, "allow-own-as-policy")), {"r1": ALL | {E, F}}),
            (
                remove(
                    leaf_xpath(R2, "allow-own-as"), map_xpath("O"), plist_xpath("L")
                ),
                {"r1": ALL},
            ),
        ],
    )


def test_unsuppress_route_map(tgen):
    """r1's aggregate of r2's routes, summary-only: r3 and r4 get the
    aggregate alone. r3's unsuppress route-map O and O's prefix-list in
    one commit: r3 also gets the routes O permits, r4 not. An edit of the
    list moves them, the removal of the map takes them away again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    aggregate = {"prefix": AGGREGATE, "summary-only": True}
    summary = {AGGREGATE}
    steps(
        tgen,
        [
            (
                merge(
                    bgp(
                        {"address-family": {"ipv4-unicast": {"aggregate": [aggregate]}}}
                    )
                ),
                {"r3": summary, "r4": summary},
            ),
            (
                merge(
                    joined(
                        route_map("O", "L"),
                        plist("L", A),
                        family(R3, {"unsuppress-policy": ["O"]}),
                    )
                ),
                {"r3": summary | {A}, "r4": summary},
            ),
            (write(plist("L", B)), {"r3": summary | {B}, "r4": summary}),
            (
                remove(leaf_xpath(R3, "unsuppress-policy")),
                {"r3": summary, "r4": summary},
            ),
            (
                remove(
                    BGP
                    + "/address-family/ipv4-unicast/aggregate[prefix='%s']" % AGGREGATE,
                    map_xpath("O"),
                    plist_xpath("L"),
                ),
                {"r3": ALL, "r4": ALL},
            ),
        ],
    )


def route_map_uses(r1, names):
    "The number of bindings that count each route-map of names in r1's bgpd."
    out = r1.vtysh_cmd("show route-map json", isjson=True, daemon="bgpd")
    assert isinstance(out, dict) and "bgpd" in out, "bgpd did not answer: %s" % out
    uses = {}
    for name in names:
        assert name in out["bgpd"], "bgpd has no route-map %s: %s" % (name, out)
        uses[name] = out["bgpd"][name]["useCount"]
    return uses


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_route_map_uses(r1, want):
    got = route_map_uses(r1, want.keys())
    return None if got == want else "bgpd counts %s, not %s" % (got, want)


def test_group_route_maps(tgen):
    """r3 and r4 are of group G. r3 writes the export route-map that G has:
    it is its own and stays when G gets another one, which r4 follows. r3
    without it has G's. A default-originate of G that loses its route-map
    has none at the members."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def group(data):
        "data as the IPv4 unicast settings of group G."
        return bgp({"group": [{"name": "G", "address-family": {"ipv4-unicast": data}}]})

    group_family = BGP + "/group[name='G']/address-family/ipv4-unicast/"
    with_default = ALL | {DEFAULT}
    y_alone = {"frr-bgp:ipv4-unicast": {"export-policy": ["Y"]}}

    def rebound(r1):
        edits_ok(r1, rebind(group_family[:-1], "/export-policy", y_alone))

    steps(
        tgen,
        [
            (
                merge(
                    joined(
                        route_map("X", "PX"),
                        route_map("Y", "PY"),
                        route_map("O", "PO"),
                        plist("PX", A),
                        plist("PY", B),
                        plist("PO", ABSENT),
                        group({"export-policy": ["X"]}),
                        bgp(
                            {
                                "neighbor": [
                                    {"address": R3, "group": "G"},
                                    {"address": R4, "group": "G"},
                                ]
                            }
                        ),
                    )
                ),
                {"r3": {A}, "r4": {A}},
            ),
            (merge(family(R3, {"export-policy": ["X"]})), {"r3": {A}, "r4": {A}}),
            (rebound, {"r4": {B}, "r3": {A}}),
            (remove(leaf_xpath(R3, "export-policy")), {"r3": {B}, "r4": {B}}),
            (remove(group_family + "export-policy"), {"r3": ALL, "r4": ALL}),
            (
                merge(group({"default-originate": {"enabled": True}})),
                {"r3": with_default, "r4": with_default},
            ),
            (
                merge(group({"default-originate": {"policy": ["O"]}})),
                {"r3": ALL, "r4": ALL},
            ),
            (
                remove(group_family + "default-originate/policy"),
                {"r3": with_default, "r4": with_default},
            ),
            (
                remove(
                    group_family + "default-originate",
                    BGP + "/neighbor[address='%s']/group" % R3,
                    BGP + "/neighbor[address='%s']/group" % R4,
                    BGP + "/group[name='G']",
                    map_xpath("X"),
                    map_xpath("Y"),
                    map_xpath("O"),
                    plist_xpath("PX"),
                    plist_xpath("PY"),
                    plist_xpath("PO"),
                ),
                {"r3": ALL, "r4": ALL},
            ),
        ],
    )


def test_list_in_use_stays(tgen):
    "mgmtd refuses to delete the prefix-list that filters r2's routes."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    native_edit_ok(
        r1,
        "merge",
        "/",
        joined(plist("USED", A), family(R2, {"import-prefix-list": "USED"})),
    )
    wait_prefixes(r1, {A})
    native_edit_refused(
        r1,
        "remove",
        plist_xpath("USED"),
        None,
        "USED",
        ROOTS,
        lambda: _wait_prefixes(r1, {A}),
    )
    remove(leaf_xpath(R2, "import-prefix-list"), plist_xpath("USED"))(r1)
    wait_prefixes(r1, ALL)


def test_deleted_neighbor_releases_route_maps(tgen):
    """A neighbor deleted with its bindings releases the route-maps they
    counted: its import, export and advertise maps count one binding
    each while it is there, none once it is gone."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    address = "192.0.2.9"
    neighbor = {
        "address": address,
        "remote-as": 65009,
        "address-family": {
            "ipv4-unicast": {
                "admin-state": "enable",
                "import-policy": ["NI"],
                "export-policy": ["NO"],
                "conditional-advertisement": {
                    "advertise-policy": ["NA"],
                    "condition": "exist",
                    "condition-policy": ["NC"],
                },
            }
        },
    }
    native_edit_ok(
        r1,
        "merge",
        "/",
        joined(
            route_map("NI", "N"),
            route_map("NO", "N"),
            route_map("NA", "N"),
            route_map("NC", "N"),
            plist("N", ABSENT),
            bgp({"neighbor": [neighbor]}),
        ),
    )
    result = _wait_route_map_uses(r1, {"NI": 1, "NO": 1, "NA": 1})
    assert result is None, result

    native_edit_ok(r1, "remove", BGP + "/neighbor[address='%s']" % address)
    result = _wait_route_map_uses(r1, {"NI": 0, "NO": 0, "NA": 0})
    assert result is None, result

    for name in ("NI", "NO", "NA", "NC"):
        native_edit_ok(r1, "remove", map_xpath(name))
    native_edit_ok(r1, "remove", plist_xpath("N"))


@pytest.mark.parametrize(
    "leaf",
    ["export-prefix-list", "export-as-path-list"],
)
def test_missing_list_refused(tgen, leaf):
    "A list that is not in the tree is refused by mgmtd, of each kind."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    native_edit_refused(
        r1,
        "merge",
        "/",
        family(R3, {leaf: "NONE"}),
        "NONE",
        ROOTS,
        lambda: _wait_prefixes(r3, ALL),
    )


def test_missing_route_map_refused(tgen):
    "An export route-map that is not in the tree is refused by mgmtd."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    native_edit_refused(
        r1,
        "merge",
        "/",
        family(R3, {"export-policy": ["NONE"]}),
        "NONE",
        ROOTS,
        lambda: _wait_prefixes(r3, ALL),
    )


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
