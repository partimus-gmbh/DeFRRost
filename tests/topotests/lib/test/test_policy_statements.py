# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policies that lib/policy_statements.py makes of the words of a test, and
what it reads back, against the data of /policy written out here.
"""

import pytest

from lib import policy_statements as ps


def statement(tree, name):
    return next(s for s in tree[ps.POLICY]["policy-statement"] if s["name"] == name)


def test_route_map():
    assert ps.route_maps(
        ps.route_map(
            "RM",
            ps.entry(
                10,
                "permit",
                matches=[
                    ps.match("ipv4-prefix-list", "P"),
                    ps.match_list("match-community", "C", exact_match=True),
                    ps.match("match-tag", 7),
                ],
                actions=[
                    ps.action("set-metric", 5),
                    ps.action("set-local-preference", "200"),
                    ps.action("set-community", "1:2 no-export additive"),
                ],
                exit_policy="next",
            ),
            ps.entry(20, "deny", matches=[ps.match("match-metric", 3)]),
            ps.entry(30, "permit"),
        )
    ) == {
        "frr-policy:policy": {
            "policy-statement": [
                {
                    "name": "RM",
                    "entry": [
                        {
                            "name": "10",
                            "from": {
                                "prefix-list": "P",
                                "community": {"list": "C", "match": "exactly-these"},
                                "tag": 7,
                            },
                            "action": {
                                "type": "next-entry",
                                "metric": {"set": 5},
                                "local-preference": {"set": 200},
                                "community": {
                                    "add": {
                                        "community": [
                                            {"global-admin": 1, "local-admin": 2}
                                        ],
                                        "well-known": ["no-export"],
                                    }
                                },
                            },
                        },
                        {
                            "name": "20",
                            "from": {"metric": 3},
                            "action": {"type": "reject"},
                        },
                        {"name": "30", "action": {"type": "accept"}},
                    ],
                }
            ]
        }
    }


def test_the_end_of_a_map():
    "A map that leaves a route open rejects it, whatever stands behind it."
    maps = ps.route_maps(
        ps.route_map("OPEN", ps.entry(10, "permit", matches=[ps.match("match-tag", 7)]))
    )
    assert statement(maps, "OPEN")["default-action"] == {"type": "reject"}
    maps = ps.route_maps(ps.route_map("ALL", ps.entry(10, "permit")))
    assert "default-action" not in statement(maps, "ALL")


def test_a_part_of_an_entry():
    "An entry without a verdict changes nothing about the verdict there is."
    maps = ps.route_maps(
        ps.route_map("RM", ps.entry(10, actions=[ps.action("set-metric", 9)]))
    )
    assert statement(maps, "RM") == {
        "name": "RM",
        "entry": [{"name": "10", "action": {"metric": {"set": 9}}}],
    }
    maps = ps.route_maps(
        ps.route_map("RM", ps.entry(10, matches=[ps.match("match-tag", 7)]))
    )
    assert statement(maps, "RM") == {
        "name": "RM",
        "entry": [{"name": "10", "from": {"tag": 7}}],
    }


COMMUNITY = {"global-admin": 1, "local-admin": 2}
OTHER = {"global-admin": 1, "local-admin": 3}


@pytest.mark.parametrize(
    "form,entries,want,made",
    [
        (
            "standard",
            [ps.entry(5, "permit", community=[COMMUNITY])],
            {"community": {"list": "C", "match": "any-member"}},
            {"community-list": [{"name": "C", "community": [COMMUNITY]}]},
        ),
        (
            "standard",
            [ps.entry(5, "permit", community=[COMMUNITY, OTHER])],
            {"community": {"list": "C", "match": "all-members"}},
            {"community-list": [{"name": "C", "community": [COMMUNITY, OTHER]}]},
        ),
        (
            "expanded",
            [ps.entry(5, "permit", regex="_1:2_")],
            {"community": {"regex-list": "C", "match": "any-member"}},
            None,
        ),
    ],
)
def test_a_condition_on_a_list_that_is_given(form, entries, want, made):
    maps = ps.route_maps(
        ps.route_map(
            "RM",
            ps.entry(10, "permit", matches=[ps.match_list("match-community", "C")]),
        ),
        lists=ps.words_of_lists(
            community=[ps.community_list("C", *entries, form=form)]
        ),
    )
    assert statement(maps, "RM")["entry"][0]["from"] == want
    tree = dict(maps[ps.POLICY])
    del tree["policy-statement"]
    if made is None:
        assert ps.names(tree, "community-regex-list") == ["C"]
    else:
        assert tree == made


def test_a_list_that_is_not_given_is_not_written():
    maps = ps.route_maps(
        ps.route_map(
            "RM",
            ps.entry(
                10,
                "permit",
                matches=[
                    ps.match("ipv4-prefix-list", "P"),
                    ps.match("as-path-list", "S"),
                    ps.match_list("match-community", "C"),
                    ps.match_list("match-extcommunity", "E"),
                    ps.match_list("match-large-community", "L"),
                ],
            ),
        )
    )
    assert list(maps[ps.POLICY]) == ["policy-statement"]


def test_prefix_lists():
    lists = [
        ps.prefix_list(
            "ipv4",
            "P",
            ps.prefix(5, "permit", "10.0.0.0/8"),
            ps.prefix(10, "permit", "10.0.0.0/8", le=32),
            ps.prefix(15, "permit", "10.1.0.0/16", ge=24, le=28),
            ps.prefix(20, "deny", "any"),
        ),
        ps.prefix_list("ipv6", "V6", ps.prefix(5, "permit", "any")),
    ]
    assert ps.filters(prefix_lists=lists) == {
        "frr-policy:policy": {
            "prefix-list": [
                {
                    "name": "P",
                    "prefix": [
                        {"ip-prefix": "10.0.0.0/8", "type": "exact"},
                        {"ip-prefix": "10.0.0.0/8", "type": "orlonger"},
                        {
                            "ip-prefix": "10.1.0.0/16",
                            "type": "range",
                            "min-length": 24,
                            "max-length": 28,
                        },
                    ],
                },
                {"name": "V6", "prefix": [{"ip-prefix": "::/0", "type": "orlonger"}]},
            ]
        }
    }


def test_what_has_no_form_is_refused():
    before = ps.prefix_list(
        "ipv4",
        "P",
        ps.prefix(5, "deny", "10.0.0.0/8"),
        ps.prefix(10, "permit", "any"),
    )
    with pytest.raises(ps.Refused, match="denies before"):
        ps.filters(prefix_lists=[before])
    with pytest.raises(ps.Refused, match="a call is not converted"):
        ps.route_maps(ps.route_map("RM", ps.entry(10, "permit", call="X")))
    with pytest.raises(ps.Refused, match="has no number"):
        ps.at_prefix_list("ipv4", "P", 5)


def test_access_lists_stay():
    v4 = ps.access_list("ipv4", "A", ps.prefix(5, "permit", "any"))
    mac = ps.access_list("mac", "M", ps.entry(5, "permit", mac="00:00:5E:00:53:01"))
    assert ps.filters(access_lists=[v4]) == {"frr-filter:lib": {"access-list": [v4]}}
    assert ps.at_root(ps.filters(access_lists=[v4])) == ps.ACCESS_LISTS
    both = ps.filters(access_lists=[v4, mac])
    assert both[ps.POLICY] == {
        "mac-list": [{"name": "M", "mac": [{"address": "00:00:5e:00:53:01"}]}]
    }
    assert ps.at_root(both) == "/"


def test_paths():
    assert ps.at_route_map("RM", 10) == (
        "/frr-policy:policy/policy-statement[name='RM']/entry[name='10']"
    )
    assert ps.at_match("RM", 10, "match-tag") == ps.at_route_map("RM", 10) + "/from/tag"
    assert ps.at_action("RM", 10, "set-metric") == (
        ps.at_route_map("RM", 10) + "/action/metric"
    )
    assert ps.at_prefix("P", "10.0.0.0/8", le=32) == (
        "/frr-policy:policy/prefix-list[name='P']"
        "/prefix[ip-prefix='10.0.0.0/8'][type='orlonger']"
    )
    assert ps.at_community_list("C", form="expanded") == (
        "/frr-policy:policy/community-regex-list[name='C']"
    )
    assert ps.at_every("route-map") == "/frr-policy:policy/policy-statement"


# A value for each clause, by the name of the clause. The rest take a name.
MATCH_VALUES = {
    "aspa": dict(aspa_direction="upstream", aspa_state="valid"),
    "evpn-l2vni": 100,
    "evpn-l3vni": 100,
    "evpn-route-type": "prefix",
    "evpn-rt2-mpls-label1": 100,
    "evpn-rt2-mpls-label2": 100,
    "evpn-rt5-mpls-label": 100,
    "ipv4-nexthop": "192.0.2.1",
    "match-as-path-count": 3,
    "match-community-limit": 3,
    "match-extcommunity-limit": 3,
    "match-metric": 3,
    "match-tag": 3,
    "match-vpn-dataplane": "vxlan",
    "peer": "192.0.2.1",
    "rpki": "valid",
    "rpki-extcommunity": "valid",
    "source-protocol": "static",
}
ACTION_VALUES = {
    "aigp-metric": "5",
    "as-path-exclude": "65001",
    "as-path-prepend": "65001",
    "as-path-replace": "any",
    "forwarding-address": "2001:db8::1",
    "ipv4-next-hop": "192.0.2.1",
    "ipv6-next-hop": "fe80::1",
    "ipv6-nexthop-global": "2001:db8::1",
    "ipv6-peer-address": True,
    "ipv6-prefer-global": True,
    "metric-type": "type-1",
    "set-community": "1:2",
    "set-evpn-gateway-ip-ipv4": "192.0.2.1",
    "set-evpn-gateway-ip-ipv6": "2001:db8::1",
    "set-evpn-l2vni": 100,
    "set-evpn-l3vni": 100,
    "set-evpn-rt2-mpls-label1": 100,
    "set-evpn-rt2-mpls-label2": 100,
    "set-evpn-rt5-mpls-label": 100,
    "set-extcommunity-evpn-rmac": "02:00:00:00:00:01",
    "set-extcommunity-none": True,
    "set-extcommunity-rt": "1:2",
    "set-extcommunity-soo": "1:2",
    "set-large-community": "1:2:3",
    "set-local-preference": "200",
    "set-metric": 5,
    "set-origin": "igp",
    "set-sr-te-color": 5,
    "src-address": "192.0.2.1",
    "table": 5,
    "weight": 5,
}


# The clauses whose form depends on where the map is bound.
BOUND = {
    "peer": ps.at_neighbor("import"),
    "as-path-exclude": ps.at_neighbor("export"),
    "as-path-replace": ps.at_neighbor("export"),
    "ipv6-peer-address": ps.at_neighbor("export", "ipv6-unicast", address="2001:db8::"),
}


def one_entry(bound=None, **clauses):
    maps = ps.route_maps(
        ps.route_map("RM", ps.entry(10, "permit", **clauses)), bound=bound
    )
    return ps.entry_at(maps, "route-map", "RM", 10)


@pytest.mark.parametrize("name", sorted(BOUND))
def test_a_clause_that_needs_the_binding(name):
    if name in ps.FROM:
        clauses = {"matches": [ps.match(name, MATCH_VALUES[name])]}
    else:
        clauses = {"actions": [ps.action(name, ACTION_VALUES[name])]}
    with pytest.raises(ps.Refused, match="bound nowhere"):
        one_entry(**clauses)


@pytest.mark.parametrize("name", sorted(ps.FROM))
def test_where_a_condition_stands(name):
    value = MATCH_VALUES.get(name, "NAME")
    if isinstance(value, dict):
        clause = ps.match(name, **value)
    elif name in ("match-community", "match-extcommunity", "match-large-community"):
        clause = ps.match_list(name, value)
    else:
        clause = ps.match(name, value)
    made = one_entry(BOUND.get(name), matches=[clause])
    assert len(ps.match_values(made, name)) == 1, made


@pytest.mark.parametrize("name", sorted(ps.ACTION))
def test_where_a_change_stands(name):
    if name in ("set-extcommunity-color", "set-extcommunity-lb"):
        leaf = {
            "set-extcommunity-color": {"extcommunity_color": "5"},
            "set-extcommunity-lb": {
                "extcommunity_lb": {"lb-type": "explicit-bandwidth", "bandwidth": 5}
            },
        }[name]
        clause = ps.action(name, **leaf)
    else:
        clause = ps.action(name, ACTION_VALUES.get(name, "NAME"))
    made = one_entry(BOUND.get(name), actions=[clause])
    assert len(ps.action_values(made, name)) == 1, made


def test_every_clause_of_a_test_has_a_place():
    "But for two that nothing says in /policy."
    from lib import policy_model

    assert set(policy_model.MATCHES) - set(ps.FROM) == {
        "evpn-default-route",
        "evpn-vni",
    }
    assert set(policy_model.SETS) == set(ps.ACTION)


def test_reading():
    maps = ps.route_maps(
        ps.route_map(
            "RM",
            ps.entry(20, "deny", matches=[ps.match("match-tag", 7)]),
            ps.entry(10, "permit", actions=[ps.action("set-metric", 9)]),
        ),
        ps.route_map("OTHER", ps.entry(10, "permit")),
    )
    assert ps.names(maps, "route-map") == ["OTHER", "RM"]
    assert ps.sequences(maps, "route-map", "RM") == [10, 20]
    assert ps.sequences(maps, "route-map", "NONE") is None
    entry = ps.entry_at(maps, "route-map", "RM", 10)
    assert ps.action_names(entry) == ["metric/set"]
    assert ps.action_values(entry, "set-metric") == [{"set": 9}]
    assert ps.match_values(entry, "match-tag") == []
    entry = ps.entry_at(maps, "route-map", "RM", 20)
    assert ps.match_names(entry) == ["tag"]
    assert ps.match_values(entry, "match-tag") == [7]
    ps.drop(maps, "route-map", "RM")
    assert ps.names(maps, "route-map") == ["OTHER"]


class Node:
    "A router that takes every edit."

    name = "r1"

    def __init__(self, tree):
        self.tree = tree
        self.edits = 0


class Tgen:
    def __init__(self, node):
        self.node = node

    def routers(self):
        return {"r1": self.node}


@pytest.fixture
def router(monkeypatch):
    "A router with a statement of its stored file, which no helper wrote."
    node = Node({"policy-statement": [{"name": "STORED"}]})

    def edit(node, op, xpath, data=None):
        assert xpath == "/frr-policy:policy"
        node.tree = data["frr-policy:policy"] if op == "replace" else {}
        node.edits += 1
        return 0, ""

    monkeypatch.setattr(ps, "native_edit_result", edit)
    monkeypatch.setattr(ps, "running", lambda node, module: node.tree)
    return Tgen(node)


def prefixes(tgen, *items):
    section = {"r1": {"prefix_lists": {"ipv4": {"P": list(items)}}}}
    return ps.configure(tgen, "prefix_lists", section, False)


def test_helper_prefix_lists(router):
    ten = {"seqid": 10, "network": "10.0.0.0/8", "action": "permit"}
    twenty = {"seqid": 20, "network": "any", "action": "deny"}
    assert prefixes(router, ten, twenty) is True
    assert ps.entries(router.node.tree, "prefix-list", "P") == [
        {"ip-prefix": "10.0.0.0/8", "type": "exact"}
    ]
    # the number names the entry that is replaced
    assert prefixes(router, dict(ten, network="10.2.0.0/16")) is True
    assert ps.entries(router.node.tree, "prefix-list", "P") == [
        {"ip-prefix": "10.2.0.0/16", "type": "exact"}
    ]
    edits = router.node.edits
    assert prefixes(router, dict(ten, network="10.2.0.0/16")) is True
    assert router.node.edits == edits
    # a deny in front of a permit has no form, and nothing changed
    refused = prefixes(router, dict(twenty, seqid=5))
    assert refused is not True and "denies before" in refused
    assert router.node.edits == edits
    assert prefixes(router, dict(ten, delete=True), dict(twenty, delete=True)) is True
    assert router.node.tree == {"policy-statement": [{"name": "STORED"}]}


def test_helper_route_maps(router):
    def maps(*items):
        return ps.configure(
            router, "route_maps", {"r1": {"route_maps": {"RM": list(items)}}}, False
        )

    assert maps({"action": "permit", "seq_id": 20, "set": {"metric": 50}}) is True
    assert maps({"action": "deny", "seq_id": 10, "match": {"ipv4": {"tag": 7}}}) is True
    assert ps.names(router.node.tree, "route-map") == ["RM", "STORED"]
    assert ps.sequences(router.node.tree, "route-map", "RM") == [10, 20]
    # an entry that is written again gains what is new
    assert maps({"action": "permit", "seq_id": 20, "set": {"locPrf": 150}}) is True
    entry = ps.entry_at(router.node.tree, "route-map", "RM", 20)
    assert entry["action"] == {
        "type": "accept",
        "metric": {"set": 50},
        "local-preference": {"set": 150},
    }
    assert maps({"delete": True}) is True
    assert ps.names(router.node.tree, "route-map") == ["STORED"]


def test_helper_build(router):
    section = {"r1": {"route_maps": {"RM": [{"action": "permit", "seq_id": 10}]}}}
    assert ps.configure(router, "route_maps", section, True) is True
    assert router.node.edits == 0
    assert ps.flush(router, ["r1", "r2"]) == (True, ["r1"])
    assert ps.names(router.node.tree, "route-map") == ["RM", "STORED"]
    assert ps.flush(router, ["r1"]) == (True, [])
