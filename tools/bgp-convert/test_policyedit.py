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
    err = refusal("route-map RM permit 10\n match rpki valid\n")
    assert err.line == "match rpki valid"
    assert err.reason == policy.UNMAPPED


def test_a_route_map_line_the_reader_does_not_map_refuses():
    err = refusal("route-map RM optimization-disabled\n")
    assert err.line == "route-map RM optimization-disabled"
    assert policy.UNMAPPED in err.reason


def test_a_list_line_the_reader_does_not_map_refuses():
    err = refusal("ip prefix-list sequence-number\n")
    assert policy.UNMAPPED in err.reason
    err = refusal("access-list A permit ip any any\n")
    assert policy.UNMAPPED in err.reason


def test_continue_in_an_entry_refuses():
    # a route-map command the reader does not map, unindented
    err = refusal("route-map RM permit 10\ncontinue 20\n")
    assert err.line == "continue 20"
    assert err.reason == policy.UNMAPPED


def test_a_community_list_of_the_other_type_refuses():
    err = refusal(
        "bgp community-list expanded C permit _1:1_\n",
        "bgp community-list standard C permit 1:1\n",
    )
    assert "standard and expanded" in err.reason
