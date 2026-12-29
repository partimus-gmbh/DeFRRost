# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The builders of lib/policy_model.py against the data mgmtd takes: the tests
that write a policy no longer spell this format out, so it is held here.
"""

from lib import policy_model as pm


def test_route_map():
    assert pm.route_maps(
        pm.route_map(
            "RM",
            pm.entry(
                10,
                "permit",
                matches=[
                    pm.match("ipv4-prefix-list", "P"),
                    pm.match_list("match-community", "C", exact_match=True),
                    pm.match("aspa", aspa_direction="upstream", aspa_state="valid"),
                ],
                actions=[
                    pm.action("set-metric", 5),
                    pm.action("set-metric", add_metric=5),
                    pm.action("set-local-preference", "200"),
                    pm.action("metric-type", "type-1"),
                ],
                exit_policy="next",
            ),
            pm.entry(20, "deny"),
        )
    ) == {
        "frr-route-map:lib": {
            "route-map": [
                {
                    "name": "RM",
                    "entry": [
                        {
                            "sequence": 10,
                            "action": "permit",
                            "match-condition": [
                                {
                                    "condition": "frr-route-map:ipv4-prefix-list",
                                    "rmap-match-condition": {"list-name": "P"},
                                },
                                {
                                    "condition": "frr-bgp-route-map:match-community",
                                    "rmap-match-condition": {
                                        "frr-bgp-route-map:comm-list": {
                                            "comm-list-name": "C",
                                            "comm-list-name-exact-match": True,
                                        }
                                    },
                                },
                                {
                                    "condition": "frr-bgp-route-map:aspa",
                                    "rmap-match-condition": {
                                        "frr-bgp-route-map:aspa-direction": "upstream",
                                        "frr-bgp-route-map:aspa-state": "valid",
                                    },
                                },
                            ],
                            "set-action": [
                                {
                                    "action": "frr-route-map:set-metric",
                                    "rmap-set-action": {"value": 5},
                                },
                                {
                                    "action": "frr-route-map:set-metric",
                                    "rmap-set-action": {"add-metric": 5},
                                },
                                {
                                    "action": "frr-bgp-route-map:set-local-preference",
                                    "rmap-set-action": {
                                        "frr-bgp-route-map:local-pref": "200"
                                    },
                                },
                                {
                                    "action": "frr-ospf-route-map:metric-type",
                                    "rmap-set-action": {
                                        "frr-ospf-route-map:metric-type": "type-1"
                                    },
                                },
                            ],
                            "exit-policy": "next",
                        },
                        {"sequence": 20, "action": "deny"},
                    ],
                }
            ]
        }
    }


def test_lists():
    assert pm.together(
        pm.filters(
            prefix_lists=[
                pm.prefix_list(
                    "ipv4",
                    "P",
                    pm.prefix(5, "permit", "10.0.0.0/8", ge=16, le=24),
                    pm.prefix(10, "deny", "any"),
                ),
                pm.prefix_list("ipv6", "P", pm.prefix(5, "permit", "2001:db8::/32")),
            ],
            access_lists=[
                pm.access_list(
                    "mac", "M", pm.entry(5, "permit", mac="02:00:00:00:00:01")
                )
            ],
        ),
        pm.bgp_lists(
            as_path=[pm.as_path_list("A", pm.entry(5, "permit", regex="^65001_"))],
            large_community=[
                pm.community_list(
                    "L", pm.entry(5, "permit", regex="1:2:3"), form="expanded"
                )
            ],
        ),
    ) == {
        "frr-filter:lib": {
            "prefix-list": [
                {
                    "type": "ipv4",
                    "name": "P",
                    "entry": [
                        {
                            "sequence": 5,
                            "action": "permit",
                            "ipv4-prefix": "10.0.0.0/8",
                            "ipv4-prefix-length-greater-or-equal": 16,
                            "ipv4-prefix-length-lesser-or-equal": 24,
                        },
                        {"sequence": 10, "action": "deny", "any": [None]},
                    ],
                },
                {
                    "type": "ipv6",
                    "name": "P",
                    "entry": [
                        {
                            "sequence": 5,
                            "action": "permit",
                            "ipv6-prefix": "2001:db8::/32",
                        }
                    ],
                },
            ],
            "access-list": [
                {
                    "type": "mac",
                    "name": "M",
                    "entry": [
                        {"sequence": 5, "action": "permit", "mac": "02:00:00:00:00:01"}
                    ],
                }
            ],
        },
        "frr-bgp-policy:bgp-policy": {
            "as-path-list": [
                {
                    "name": "A",
                    "entry": [{"sequence": 5, "action": "permit", "regex": "^65001_"}],
                }
            ],
            "large-community-list": [
                {
                    "name": "L",
                    "type": "expanded",
                    "entry": [{"sequence": 5, "action": "permit", "regex": "1:2:3"}],
                }
            ],
        },
    }


def test_paths():
    assert pm.at_route_map("R") == "/frr-route-map:lib/route-map[name='R']"
    assert pm.at_match("R", 10, "rpki") == (
        "/frr-route-map:lib/route-map[name='R']/entry[sequence='10']"
        "/match-condition[condition='frr-bgp-route-map:rpki']"
    )
    assert pm.at_action("R", 10, "set-metric") == (
        "/frr-route-map:lib/route-map[name='R']/entry[sequence='10']"
        "/set-action[action='frr-route-map:set-metric']"
    )
    assert pm.at_prefix_list("ipv6", "P", 5) == (
        "/frr-filter:lib/prefix-list[type='ipv6'][name='P']/entry[sequence='5']"
    )
    assert pm.at_access_list("ipv4", "A") == (
        "/frr-filter:lib/access-list[type='ipv4'][name='A']"
    )
    assert (
        pm.at_as_path_list("A") == "/frr-bgp-policy:bgp-policy/as-path-list[name='A']"
    )
    assert pm.at_community_list("E", kind="extended-community-list") == (
        "/frr-bgp-policy:bgp-policy/extended-community-list[name='E']"
    )


def test_read_clause():
    clause = pm.match("ipv4-prefix-list", "P")
    assert pm.value_of(clause) == {"list-name": "P"}
    pm.value_of(clause)["list-name"] = "Q"
    assert clause == pm.condition("frr-route-map:ipv4-prefix-list", {"list-name": "Q"})
    assert pm.value_of({"condition": "frr-bgp-route-map:evpn-default-route"}) == {}


def test_clause_names():
    assert pm.match_name("rpki") == "frr-bgp-route-map:rpki"
    assert pm.match_name("ipv6-multicast-group-prefix-list") == (
        "frr-pim-route-map:ipv6-multicast-group-prefix-list"
    )
    assert pm.action_name("set-metric") == "frr-route-map:set-metric"
    assert pm.action_name("src-address") == "frr-zebra-route-map:src-address"
    assert pm.match("evpn-default-route", [None]) == {
        "condition": "frr-bgp-route-map:evpn-default-route",
        "rmap-match-condition": {"frr-bgp-route-map:evpn-default-route": [None]},
    }
    assert pm.action("comm-list-add", "L") == {
        "action": "frr-bgp-route-map:comm-list-add",
        "rmap-set-action": {"frr-bgp-route-map:comm-list-name-add": "L"},
    }


def test_route_map_values():
    assert pm.route_map("R") == {"name": "R", "entry": []}
    assert pm.route_map("R", optimization_disabled=True) == {
        "name": "R",
        "optimization-disabled": True,
    }
    assert pm.route_map("R", pm.entry(5, "deny"), optimization_disabled=False) == {
        "name": "R",
        "entry": [{"sequence": 5, "action": "deny"}],
        "optimization-disabled": False,
    }


def test_data_by_kind():
    prefixes = pm.filter_list("prefix-list", "ipv6", "P")
    assert prefixes == {"type": "ipv6", "name": "P", "entry": []}
    assert pm.of_kind("prefix-list", prefixes) == pm.filters(prefix_lists=[prefixes])
    accesses = pm.filter_list("access-list", "ipv4", "A")
    assert pm.of_kind("access-list", accesses) == pm.filters(access_lists=[accesses])
    alias = {"global-admin": 65001, "local-admin": 1, "alias": "X"}
    assert pm.of_kind("community-alias", alias) == {
        "frr-bgp-policy:bgp-policy": {"community-alias": [alias]}
    }
    assert pm.of_kind("route-map", pm.route_map("R")) == pm.route_maps(
        pm.route_map("R")
    )
    assert pm.alone("community-list", pm.community_list("C")) == {
        "frr-bgp-policy:community-list": [{"name": "C", "entry": []}]
    }
    assert pm.entry_alone("prefix-list", pm.entry(5, "permit")) == {
        "frr-filter:entry": [{"sequence": 5, "action": "permit"}]
    }


def test_paths_by_kind():
    assert pm.at_filter_list("prefix-list", "ipv6", "P", 5) == (
        pm.at_prefix_list("ipv6", "P", 5)
    )
    assert pm.at_filter_list("access-list", "ipv4", "A") == (
        pm.at_access_list("ipv4", "A")
    )
    assert pm.at_community_alias(65001, 100) == (
        "/frr-bgp-policy:bgp-policy"
        "/community-alias[global-admin='65001'][local-admin='100']"
    )
    assert pm.at_every("large-community-alias") == (
        "/frr-bgp-policy:bgp-policy/large-community-alias"
    )
    assert pm.words_at_prefix_list("ipv4", "P") == 'frr-filter:lib prefix-list ipv4 "P"'
    assert pm.words_at_prefix_list("ipv4", "P", 7) == (
        'frr-filter:lib prefix-list ipv4 "P" entry 7'
    )


def held():
    "A tree as mgmtd shows it: an identity of frr-route-map without its module."
    return {
        "frr-route-map:lib": {
            "route-map": [
                {
                    "name": "S",
                    "entry": [
                        {
                            "sequence": 20,
                            "action": "permit",
                            "match-condition": [
                                {
                                    "condition": "ipv4-prefix-list",
                                    "rmap-match-condition": {"list-name": "P"},
                                }
                            ],
                            "set-action": [
                                {
                                    "action": "set-metric",
                                    "rmap-set-action": {"value": 5},
                                },
                                {
                                    "action": "frr-bgp-route-map:weight",
                                    "rmap-set-action": {"frr-bgp-route-map:weight": 7},
                                },
                            ],
                        },
                        {"sequence": 10, "action": "deny"},
                    ],
                },
                {"name": "EMPTY"},
            ]
        }
    }


def test_read_back():
    tree = held()
    for data in (tree, tree["frr-route-map:lib"]):
        assert pm.names(data, "route-map") == ["EMPTY", "S"]
        assert pm.sequences(data, "route-map", "S") == [10, 20]
        assert pm.sequences(data, "route-map", "EMPTY") == []
        assert pm.sequences(data, "route-map", "NONE") is None
        assert pm.entry_at(data, "route-map", "S", 30) is None
        assert pm.entry_at(data, "route-map", "NONE", 10) is None
        entry = pm.entry_at(data, "route-map", "S", 20)
        assert pm.match_names(entry) == [pm.match_name("ipv4-prefix-list")]
        assert pm.action_names(entry) == [
            pm.action_name("set-metric"),
            pm.action_name("weight"),
        ]
        assert pm.match_values(entry, "ipv4-prefix-list") == [{"list-name": "P"}]
        assert pm.match_values(entry, "rpki") == []
        assert pm.action_values(entry, "weight") == [
            pm.value_of(pm.action("weight", 7))
        ]
        assert pm.action_names(pm.entry_at(data, "route-map", "S", 10)) == []
        assert pm.names(data, "prefix-list") == []
    assert pm.names({}, "route-map") == []
    # what datastore() gives at the path of one list
    alone = pm.alone("access-list", pm.access_list("ipv4", "A", pm.entry(5, "deny")))
    assert pm.sequences(alone, "access-list", "A") == [5]


def test_change_what_was_read():
    tree = held()
    entry = pm.entry_at(tree, "route-map", "S", 20)
    pm.action_values(entry, "set-metric")[0].update(value=88)
    pm.entries(tree, "route-map", "S").append(pm.entry(30, "deny"))
    pm.drop(tree, "route-map", "EMPTY", "NONE")
    want = held()
    want["frr-route-map:lib"]["route-map"].pop()
    entries = want["frr-route-map:lib"]["route-map"][0]["entry"]
    entries[0]["set-action"][0]["rmap-set-action"]["value"] = 88
    entries.append({"sequence": 30, "action": "deny"})
    assert tree == want
