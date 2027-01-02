# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests of policyedit.py: the policy lines of a run-time site as edits of
the policy modules. python3 -m pytest.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import policy  # noqa: E402
import policyedit  # noqa: E402
import snippet  # noqa: E402

RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
BGP_POLICY = "/frr-bgp-policy:bgp-policy"


def start(text):
    "The policy modules of a start text."
    return policy.modules(policy.read(text, "start").objects)


def apply(text, start_text="", bgp_lists=True):
    """The edits of one site's lines on a router whose start holds
    start_text."""
    state = policyedit.State(start(start_text), bgp_lists)
    ops, rest = policyedit.split(["configure terminal"] + text.splitlines(), bgp_lists)
    edits, _ = state.apply(ops)
    return edits


def refusal(text, start_text="", bgp_lists=True):
    with pytest.raises(snippet.Refused) as err:
        apply(text, start_text, bgp_lists)
    return err.value


# ----------------------------------------------------------------- split


def test_split_takes_policy_lines_and_leaves_the_rest_in_order():
    lines = [
        "configure terminal",
        "route-map RM permit 10",
        " match ip address prefix-list PL",
        " set metric 5",
        "exit",
        "ip prefix-list PL seq 5 permit 10.0.0.0/8",
        "router bgp 65001",
        " neighbor 10.0.0.2 route-map RM in",
        "exit",
        "interface eth0",
        " ip address 10.0.0.1/24",
        "end",
    ]
    ops, rest = policyedit.split(lines, True)
    assert ops == [
        (None, "route-map RM permit 10"),
        ("route-map RM permit 10", "match ip address prefix-list PL"),
        ("route-map RM permit 10", "set metric 5"),
        (None, "ip prefix-list PL seq 5 permit 10.0.0.0/8"),
    ]
    assert rest == [
        "configure terminal",
        "router bgp 65001",
        " neighbor 10.0.0.2 route-map RM in",
        "exit",
        "interface eth0",
        " ip address 10.0.0.1/24",
        "end",
    ]


def test_split_ends_an_entry_at_a_line_of_another_node():
    ops, rest = policyedit.split(
        [
            "configure terminal",
            "route-map RM deny 20",
            "set weight 3",
            "router bgp 65001",
            " address-family ipv4 vpn",
            "  route-map vpn import RM",
        ],
        True,
    )
    assert ops == [
        (None, "route-map RM deny 20"),
        ("route-map RM deny 20", "set weight 3"),
    ]
    assert rest == [
        "configure terminal",
        "router bgp 65001",
        " address-family ipv4 vpn",
        "  route-map vpn import RM",
    ]


def test_split_leaves_the_lists_of_bgp_to_a_classic_bgpd():
    lines = [
        "configure terminal",
        "bgp community-list standard C permit 1:1",
        "bgp as-path access-list AP permit ^65",
        "access-list A permit any",
    ]
    ops, rest = policyedit.split(lines, False)
    assert ops == [(None, "access-list A permit any")]
    assert rest == lines[:3]
    ops, rest = policyedit.split(lines, True)
    assert [text for _, text in ops] == lines[1:]


def test_split_takes_nothing_outside_the_configuration_mode():
    lines = ["show route-map RM", "configure terminal", "route-map RM permit 5", "end"]
    ops, rest = policyedit.split(lines, True)
    assert ops == [(None, "route-map RM permit 5")]
    assert rest == ["show route-map RM", "configure terminal", "end"]


# -------------------------------------------------------- positive lines


def test_a_new_route_map_entry_is_one_merge():
    edits = apply(
        "route-map RM permit 10\n"
        " description to the core\n"
        " match ip address prefix-list PL\n"
        " set community 1:1 additive\n"
        " call OTHER\n"
        " on-match goto 30\n"
    )
    assert edits == [
        (
            "merge",
            RMAP,
            {
                "frr-route-map:lib": {
                    "route-map": [
                        {
                            "name": "RM",
                            "entry": [
                                {
                                    "sequence": 10,
                                    "action": "permit",
                                    "description": "to the core",
                                    "match-condition": [
                                        {
                                            "condition": "frr-route-map:ipv4-prefix-list",
                                            "rmap-match-condition": {"list-name": "PL"},
                                        }
                                    ],
                                    "set-action": [
                                        {
                                            "action": "frr-bgp-route-map:set-community",
                                            "rmap-set-action": {
                                                "frr-bgp-route-map:community-string": "1:1 additive"
                                            },
                                        }
                                    ],
                                    "call": "OTHER",
                                    "exit-policy": "goto",
                                    "goto-value": 30,
                                }
                            ],
                        }
                    ]
                }
            },
        )
    ]


def test_a_clause_added_to_an_entry_of_the_start_merges_only_the_clause():
    edits = apply(
        "route-map RM permit 10\n set metric 7\n",
        "route-map RM permit 10\n match tag 1\n",
    )
    assert edits == [
        (
            "merge",
            RMAP,
            {
                "frr-route-map:lib": {
                    "route-map": [
                        {
                            "name": "RM",
                            "entry": [
                                {
                                    "sequence": 10,
                                    "set-action": [
                                        {
                                            "action": "frr-route-map:set-metric",
                                            "rmap-set-action": {"value": 7},
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                }
            },
        )
    ]


def test_a_clause_of_the_same_kind_replaces_the_old_value():
    edits = apply(
        "route-map RM permit 10\n set community none\n",
        "route-map RM permit 10\n set community 1:1\n",
    )
    path = (
        RMAP + "/route-map[name='RM']/entry[sequence='10']"
        "/set-action[action='frr-bgp-route-map:set-community']"
        "/rmap-set-action/frr-bgp-route-map:community-string"
    )
    assert edits[0] == ("delete", path, None)
    assert edits[1][0] == "merge"
    entry = edits[1][2]["frr-route-map:lib"]["route-map"][0]["entry"][0]
    assert entry["set-action"] == [
        {
            "action": "frr-bgp-route-map:set-community",
            "rmap-set-action": {"frr-bgp-route-map:community-none": True},
        }
    ]
    assert len(edits) == 2


def test_an_entry_entered_again_with_the_other_action_keeps_its_clauses():
    edits = apply("route-map RM deny 10\n", "route-map RM permit 10\n match tag 1\n")
    assert edits == [
        (
            "merge",
            RMAP,
            {
                "frr-route-map:lib": {
                    "route-map": [
                        {"name": "RM", "entry": [{"sequence": 10, "action": "deny"}]}
                    ]
                }
            },
        )
    ]


def test_an_entry_entered_again_unchanged_gives_no_edit():
    assert apply("route-map RM permit 10\n", "route-map RM permit 10\n") == []


def test_prefix_lists_and_access_lists_merge_into_the_filter_module():
    edits = apply(
        "ip prefix-list PL seq 5 permit 10.0.0.0/8 le 24\n"
        "ipv6 prefix-list P6 permit 2001:db8::/32\n"
        "access-list A remark the hosts\n"
        "access-list A permit any\n"
    )
    assert edits == [
        (
            "merge",
            FILTER,
            {
                "frr-filter:lib": {
                    "prefix-list": [
                        {
                            "type": "ipv4",
                            "name": "PL",
                            "entry": [
                                {
                                    "sequence": 5,
                                    "action": "permit",
                                    "ipv4-prefix": "10.0.0.0/8",
                                    "ipv4-prefix-length-lesser-or-equal": 24,
                                }
                            ],
                        },
                        {
                            "type": "ipv6",
                            "name": "P6",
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
                            "type": "ipv4",
                            "name": "A",
                            "remark": "the hosts",
                            "entry": [
                                {"sequence": 5, "action": "permit", "any": [None]}
                            ],
                        }
                    ],
                }
            },
        )
    ]


def test_an_entry_without_seq_follows_the_highest_of_the_start():
    edits = apply(
        "ip prefix-list PL permit 10.2.0.0/16\n",
        "ip prefix-list PL seq 12 permit 10.1.0.0/16\n",
    )
    entry = edits[0][2]["frr-filter:lib"]["prefix-list"][0]["entry"]
    assert entry == [{"sequence": 17, "action": "permit", "ipv4-prefix": "10.2.0.0/16"}]


def test_an_entry_without_seq_that_is_there_already_changes_nothing():
    assert (
        apply(
            "access-list A permit 10.0.0.0/8\n",
            "access-list A seq 20 permit 10.0.0.0/8\n",
        )
        == []
    )


def test_an_entry_with_seq_replaces_the_entry_of_that_seq():
    edits = apply(
        "ip prefix-list PL seq 5 deny 10.0.0.0/8\n",
        "ip prefix-list PL seq 5 permit 10.0.0.0/8 ge 16\n",
    )
    base = FILTER + "/prefix-list[type='ipv4'][name='PL']/entry[sequence='5']"
    assert edits == [
        ("delete", base + "/ipv4-prefix-length-greater-or-equal", None),
        (
            "merge",
            FILTER,
            {
                "frr-filter:lib": {
                    "prefix-list": [
                        {
                            "type": "ipv4",
                            "name": "PL",
                            "entry": [{"sequence": 5, "action": "deny"}],
                        }
                    ]
                }
            },
        ),
    ]


def test_the_lists_of_bgp_merge_into_their_module_for_a_model_bgpd():
    edits = apply(
        "bgp community-list standard C permit 1:1\n"
        "bgp as-path access-list AP seq 10 permit ^65\n"
    )
    assert edits == [
        (
            "merge",
            BGP_POLICY,
            {
                "frr-bgp-policy:bgp-policy": {
                    "as-path-list": [
                        {
                            "name": "AP",
                            "entry": [
                                {"sequence": 10, "action": "permit", "regex": "^65"}
                            ],
                        }
                    ],
                    "community-list": [
                        {
                            "name": "C",
                            "type": "standard",
                            "entry": [
                                {
                                    "sequence": 5,
                                    "action": "permit",
                                    "community": [
                                        {"global-admin": 1, "local-admin": 1}
                                    ],
                                }
                            ],
                        }
                    ],
                }
            },
        )
    ]


def test_a_route_map_and_a_list_of_one_site_merge_per_module():
    edits = apply(
        "ip prefix-list PL seq 5 permit any\nroute-map RM permit 10\n set metric 1\n"
    )
    assert [(op, xpath) for op, xpath, _ in edits] == [
        ("merge", FILTER),
        ("merge", RMAP),
    ]


def test_a_clause_the_reader_does_not_map_refuses_with_its_reason():
    err = refusal("route-map RM permit 10\n set frobnicate 5\n")
    assert err.line == "set frobnicate 5"
    assert err.reason == policy.UNMAPPED


def test_a_route_map_line_the_reader_does_not_map_refuses():
    err = refusal("route-map RM optimization-disabled\n")
    assert err.line == "route-map RM optimization-disabled"
    assert policy.UNMAPPED in err.reason


def test_a_list_line_the_reader_does_not_map_refuses():
    err = refusal("ip prefix-list sequence-number\n")
    assert policy.UNMAPPED in err.reason
    err = refusal("access-list A permit tcp any any\n")
    assert policy.UNMAPPED in err.reason


def test_continue_in_an_entry_is_on_match_goto():
    # a route-map command written unindented
    ((op, path, value),) = apply("route-map RM permit 10\ncontinue 20\n")
    (entry,) = value[policy.RMAP]["route-map"][0]["entry"]
    assert (entry["exit-policy"], entry["goto-value"]) == ("goto", 20)


def test_a_community_list_of_the_other_type_refuses():
    err = refusal(
        "bgp community-list expanded C permit _1:1_\n",
        "bgp community-list standard C permit 1:1\n",
    )
    assert "standard and expanded" in err.reason


# ------------------------------------------------------------- no forms

MAP_START = (
    "route-map RM permit 10\n"
    " description to the core\n"
    " match ip address prefix-list PL\n"
    " match ip address A\n"
    " set community 1:1\n"
    " set metric 5\n"
    " call OTHER\n"
    " on-match goto 30\n"
    "route-map RM deny 20\n"
)
ENTRY = RMAP + "/route-map[name='RM']/entry[sequence='10']"


def deletes(text, start_text):
    edits = apply(text, start_text)
    assert all(op == "delete" for op, _, _ in edits), edits
    return [xpath for _, xpath, _ in edits]


def test_no_route_map_deletes_the_map():
    assert deletes("no route-map RM\n", MAP_START) == [RMAP + "/route-map[name='RM']"]


def test_no_route_map_with_an_entry_deletes_the_entry_whatever_its_action():
    assert deletes("no route-map RM permit 20\n", MAP_START) == [
        RMAP + "/route-map[name='RM']/entry[sequence='20']"
    ]


def test_the_last_entry_deleted_leaves_the_map():
    assert deletes("no route-map RM permit 5\n", "route-map RM permit 5\n") == [
        RMAP + "/route-map[name='RM']/entry[sequence='5']"
    ]


def test_no_route_map_that_is_not_there_changes_nothing():
    assert apply("no route-map NONE\nno route-map RM permit 99\n", MAP_START) == []


def test_no_match_without_its_value_deletes_the_condition():
    assert deletes(
        "route-map RM permit 10\n no match ip address prefix-list\n", MAP_START
    ) == [ENTRY + "/match-condition[condition='frr-route-map:ipv4-prefix-list']"]


def test_no_match_ip_address_leaves_the_prefix_list_match():
    assert deletes("route-map RM permit 10\n no match ip address\n", MAP_START) == [
        ENTRY + "/match-condition[condition='frr-route-map:ipv4-address-list']"
    ]


def test_no_set_with_or_without_its_value_deletes_the_action():
    assert deletes(
        "route-map RM permit 10\n no set community\n no set metric 9\n", MAP_START
    ) == [
        ENTRY + "/set-action[action='frr-route-map:set-metric']",
        ENTRY + "/set-action[action='frr-bgp-route-map:set-community']",
    ]


def test_no_description_call_and_on_match_delete_their_leaves():
    assert sorted(
        deletes(
            "route-map RM permit 10\n no description\n no call\n no on-match goto\n",
            MAP_START,
        )
    ) == sorted(
        [
            ENTRY + "/description",
            ENTRY + "/call",
            ENTRY + "/exit-policy",
            ENTRY + "/goto-value",
        ]
    )


def test_a_no_clause_that_is_not_there_changes_nothing():
    assert apply("route-map RM deny 20\n no set metric\n", MAP_START) == []


def test_a_no_clause_without_a_rule_refuses():
    err = refusal("route-map RM permit 10\n no set ipv6 next-hop\n", MAP_START)
    assert err.line == "no set ipv6 next-hop"
    assert err.reason == policyedit.NO_RULE


def test_no_continue_deletes_the_leaves_of_on_match():
    assert sorted(deletes("route-map RM permit 10\n no continue\n", MAP_START)) == [
        ENTRY + "/exit-policy",
        ENTRY + "/goto-value",
    ]


LISTS_START = (
    "ip prefix-list PL description the nets\n"
    "ip prefix-list PL seq 5 permit 10.0.0.0/8\n"
    "ip prefix-list PL seq 10 permit 10.1.0.0/16 le 24\n"
    "ipv6 prefix-list PL seq 5 permit any\n"
    "access-list A remark the hosts\n"
    "access-list A seq 5 permit 10.0.0.1/32\n"
    "access-list A seq 10 deny any\n"
    "bgp as-path access-list AP seq 5 permit ^65\n"
    "bgp community-list standard C seq 5 permit 1:1\n"
    "bgp community-list standard C seq 10 permit 2:2\n"
)
PL = FILTER + "/prefix-list[type='ipv4'][name='PL']"
ACL = FILTER + "/access-list[type='ipv4'][name='A']"


def test_no_prefix_list_deletes_the_list_of_its_family():
    assert deletes("no ip prefix-list PL\n", LISTS_START) == [PL]
    assert deletes("no ipv6 prefix-list PL\n", LISTS_START) == [
        FILTER + "/prefix-list[type='ipv6'][name='PL']"
    ]


def test_no_prefix_list_entry_by_seq_with_or_without_its_value():
    assert deletes("no ip prefix-list PL seq 10\n", LISTS_START) == [
        PL + "/entry[sequence='10']"
    ]
    assert deletes("no ip prefix-list PL seq 5 permit 10.0.0.0/8\n", LISTS_START) == [
        PL + "/entry[sequence='5']"
    ]


def test_no_prefix_list_entry_without_seq_deletes_the_entry_of_that_value():
    assert deletes("no ip prefix-list PL permit 10.1.0.0/16 le 24\n", LISTS_START) == [
        PL + "/entry[sequence='10']"
    ]
    assert apply("no ip prefix-list PL permit 10.1.0.0/16\n", LISTS_START) == []


def test_no_prefix_list_description_deletes_the_remark():
    assert deletes("no ip prefix-list PL description\n", LISTS_START) == [
        PL + "/remark"
    ]


def test_no_access_list_forms():
    assert deletes("no access-list A\n", LISTS_START) == [ACL]
    assert deletes("no access-list A seq 5\n", LISTS_START) == [
        ACL + "/entry[sequence='5']"
    ]
    assert deletes("no access-list A deny any\n", LISTS_START) == [
        ACL + "/entry[sequence='10']"
    ]
    assert deletes("no access-list A remark the hosts\n", LISTS_START) == [
        ACL + "/remark"
    ]


def test_no_forms_of_the_lists_of_bgp():
    base = BGP_POLICY + "/community-list[name='C']"
    assert deletes("no bgp community-list standard C\n", LISTS_START) == [base]
    assert deletes("no bgp community-list standard C permit 2:2\n", LISTS_START) == [
        base + "/entry[sequence='10']"
    ]
    assert deletes("no bgp as-path access-list AP\n", LISTS_START) == [
        BGP_POLICY + "/as-path-list[name='AP']"
    ]
    # the last entry: classic deletes the list it leaves empty
    assert deletes("no bgp as-path access-list AP permit ^65\n", LISTS_START) == [
        BGP_POLICY + "/as-path-list[name='AP']"
    ]


def test_the_last_entry_of_a_list_deleted_deletes_the_list():
    assert deletes("no ipv6 prefix-list PL seq 5\n", LISTS_START) == [
        FILTER + "/prefix-list[type='ipv6'][name='PL']"
    ]
    assert deletes(
        "no bgp community-list standard C seq 5\n"
        "no bgp community-list standard C seq 10\n",
        LISTS_START,
    ) == [BGP_POLICY + "/community-list[name='C']"]


def test_the_last_entry_of_a_list_with_a_remark_deleted_refuses():
    err = refusal("no access-list A seq 5\nno access-list A seq 10\n", LISTS_START)
    assert err.reason == policyedit.EMPTY_WITH_REMARK


def test_a_no_form_of_a_list_whose_value_the_reader_cannot_read_refuses():
    err = refusal("no access-list A permit tcp any any\n", LISTS_START)
    assert err.reason == policyedit.NO_RULE


def test_a_no_form_of_a_list_that_is_not_there_changes_nothing():
    assert apply("no ip prefix-list NONE\nno access-list B seq 5\n", LISTS_START) == []


def test_an_extended_community_list_and_an_alias_at_run_time():
    ((_, _, value),) = apply(
        "bgp extcommunity-list standard E seq 5 permit rt 65001:1\n"
        "bgp community alias 65001:1 one\n"
    )
    doc = value[policy.BGP_POLICY]
    assert doc["extended-community-list"][0]["entry"][0]["route-target"] == {
        "as2": [{"global-admin": 65001, "local-admin": 1}]
    }
    assert doc["community-alias"] == [
        {"global-admin": 65001, "local-admin": 1, "alias": "one"}
    ]
    start = "bgp extcommunity-list standard E seq 5 permit rt 65001:1\n"
    assert [e[:2] for e in apply("no bgp extcommunity-list E\n", start)] == [
        ("delete", "/frr-bgp-policy:bgp-policy/extended-community-list[name='E']")
    ]


def test_no_forms_of_the_run_time_clauses_without_their_value():
    start_text = (
        "route-map RM permit 10\n"
        " match rpki valid\n"
        " match as-path-count 2\n"
        " match community-limit 3\n"
        " match multicast-source-interface r1-eth0\n"
        " set extcommunity evpn rmac 02:00:00:00:00:0a\n"
        " set aigp-metric +1\n"
    )
    for line, identity in (
        ("no match rpki", "match-condition[condition='frr-bgp-route-map:rpki']"),
        (
            "no match as-path-count",
            "match-condition[condition='frr-bgp-route-map:match-as-path-count']",
        ),
        (
            "no match community-limit",
            "match-condition[condition='frr-bgp-route-map:match-community-limit']",
        ),
        (
            "no match multicast-source-interface",
            "match-condition[condition='frr-pim-route-map:multicast-source-interface']",
        ),
        (
            "no set extcommunity evpn rmac",
            "set-action[action='frr-bgp-route-map:set-extcommunity-evpn-rmac']",
        ),
        (
            "no set aigp-metric",
            "set-action[action='frr-bgp-route-map:aigp-metric']",
        ),
    ):
        text = "route-map RM permit 10\n %s\n" % line
        assert deletes(text, start_text) == [
            RMAP + "/route-map[name='RM']/entry[sequence='10']/" + identity
        ], line


NEXT_HOP = ENTRY + "/set-action[action='%s']"


def test_a_clause_of_one_classic_rule_replaces_one_of_another_identity():
    edits = apply(
        "route-map RM permit 10\n set ip next-hop peer-address\n",
        "route-map RM permit 10\n set ip next-hop 10.0.0.1\n",
    )
    assert edits[0] == ("delete", NEXT_HOP % "frr-route-map:ipv4-next-hop", None)
    entry = edits[1][2]["frr-route-map:lib"]["route-map"][0]["entry"][0]
    assert [a["action"] for a in entry["set-action"]] == [
        "frr-bgp-route-map:set-ipv4-nexthop"
    ]
    assert len(edits) == 2


def test_a_no_form_deletes_the_clause_of_its_classic_rule_whatever_identity():
    assert deletes(
        "route-map RM permit 10\n no set ip next-hop\n",
        "route-map RM permit 10\n set ip next-hop peer-address\n",
    ) == [NEXT_HOP % "frr-bgp-route-map:set-ipv4-nexthop"]
