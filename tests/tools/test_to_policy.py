# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
tools/bgp-convert/topolicy.py: a configuration with route-maps and lists
into one with /policy. A case for each form that is converted, with what it
becomes, and one for each that is refused, with the line and the reason.
"""

import argparse
import copy
import itertools
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(SRCDIR, "tools", "bgp-convert"))

import conffile  # noqa: E402
import convert as convert_tool  # noqa: E402
import model  # noqa: E402
import policyplaces  # noqa: E402
import topolicy  # noqa: E402

RMAP = "frr-route-map:lib"
FILTER = "frr-filter:lib"
LISTS = "frr-bgp-policy:bgp-policy"
VRF = "frr-vrf:vrf"
BGP = "frr-bgp-route-map:"
POLICY = "frr-policy:policy"
AS = 65001


def section(doc, head="hostname r1\n"):
    return conffile.with_section(head, doc)


def bound(leaf="import-route-map", name="M", family="ipv4-unicast", **peer):
    """An instance with one external neighbor that binds the map M."""
    peer = dict({"address": "192.0.2.2", "remote-as": 65002}, **peer)
    peer["address-family"] = {family: {leaf: name}}
    bgp = {"autonomous-system": AS, "neighbor": [peer]}
    return {VRF: [{"name": "default", "frr-bgp:bgp": bgp}]}


def originated(name="M"):
    "A network that passes the map."
    family = {
        "ipv4-unicast": {"network": [{"prefix": "10.0.0.0/8", "route-map": name}]}
    }
    bgp = {"autonomous-system": AS, "address-family": family}
    return {VRF: [{"name": "default", "frr-bgp:bgp": bgp}]}


def entry(sequence=10, action="permit", match=(), sets=(), **more):
    out = dict({"sequence": sequence, "action": action}, **more)
    if match:
        out["match-condition"] = [
            {"condition": i, "rmap-match-condition": v} for i, v in match
        ]
    if sets:
        out["set-action"] = [{"action": i, "rmap-set-action": v} for i, v in sets]
    return out


def a_map(*entries, name="M", **more):
    return {RMAP: {"route-map": [dict({"name": name, "entry": list(entries)}, **more)]}}


def prefixes(*entries, name="L", family="ipv4"):
    out = []
    for at, one in enumerate(entries, 1):
        action, prefix, low, high = (tuple(one) + (None, None))[:4]
        new = {"sequence": at * 5, "action": action}
        if prefix == "any":
            new["any"] = [None]
        else:
            new[family + "-prefix"] = prefix
        if low is not None:
            new[family + "-prefix-length-greater-or-equal"] = low
        if high is not None:
            new[family + "-prefix-length-lesser-or-equal"] = high
        out.append(new)
    return {"type": family, "name": name, "entry": out}


def communities(*entries, kind="community-list", type_="standard", name="C"):
    """A list whose entries are (action, value, ...): "1:2" texts, or a
    pattern in an expanded one."""
    out = []
    for at, (action, *values) in enumerate(entries, 1):
        new = {"sequence": at * 5, "action": action}
        if type_ == "expanded":
            new["regex"] = values[0]
        elif kind == "community-list":
            new["community"] = [pair(v) for v in values]
        else:
            new["large-community"] = [triple(v) for v in values]
        out.append(new)
    return {LISTS: {kind: [{"name": name, "type": type_, "entry": out}]}}


def pair(text):
    high, low = text.split(":")
    return {"global-admin": int(high), "local-admin": int(low)}


def triple(text):
    a, b, c = text.split(":")
    return {"global-admin": int(a), "local-data-1": int(b), "local-data-2": int(c)}


def merged(*docs):
    out = {}
    for doc in docs:
        for key, value in doc.items():
            if isinstance(value, dict) and key in out:
                for kind, items in value.items():
                    out[key].setdefault(kind, []).extend(copy.deepcopy(items))
            else:
                out[key] = copy.deepcopy(value)
    return out


# what convert() made, for the last case
MADE = []


def convert(*docs, head="hostname r1\n"):
    "The new document, the notes and the new text before it."
    text, result = topolicy.convert_text(section(merged(*docs), head))
    assert result.refusals == []
    new_head, doc = conffile.split_section(text)
    MADE.append(copy.deepcopy(doc))
    return doc, [n for _, n in result.notes], new_head


def refusals(*docs, head="hostname r1\n"):
    text, result = topolicy.convert_text(section(merged(*docs), head))
    assert text is None
    return [r for _, r in result.refusals]


def statement(doc, name="M"):
    for one in doc[POLICY]["policy-statement"]:
        if one["name"] == name:
            return one
    raise KeyError(name)


def held(doc, kind, name):
    for one in doc[POLICY][kind]:
        if one["name"] == name:
            return {k: v for k, v in one.items() if k != "name"}
    raise KeyError(name)


REJECT = {"type": "reject"}
ACCEPT = {"type": "accept"}


# the walk


def test_the_flow_of_a_map():
    doc, _, _ = convert(
        a_map(
            entry(30, match=[("frr-route-map:match-tag", {"tag": 3})]),
            entry(10, "deny", match=[("frr-route-map:match-tag", {"tag": 1})]),
            entry(
                20,
                sets=[("frr-route-map:set-tag", {"tag": 2})],
                **{"exit-policy": "next"}
            ),
            description="ours",
        )
    )
    assert statement(doc) == {
        "name": "M",
        "description": "ours",
        "entry": [
            {"name": "10", "from": {"tag": 1}, "action": REJECT},
            {"name": "20", "action": {"type": "next-entry", "tag": 2}},
            {"name": "30", "from": {"tag": 3}, "action": ACCEPT},
        ],
        "default-action": REJECT,
    }


def test_an_entry_for_every_route_needs_no_default():
    doc, _, _ = convert(a_map(entry(10)))
    assert "default-action" not in statement(doc)


def test_a_map_without_an_entry_rejects():
    doc, _, _ = convert(a_map())
    assert statement(doc) == {"name": "M", "default-action": REJECT}


def test_on_match_next_in_the_last_entry_accepts():
    last = entry(10, **{"exit-policy": "next"})
    doc, _, _ = convert(a_map(last))
    assert statement(doc)["entry"] == [{"name": "10", "action": ACCEPT}]
    peer = bound()
    family = peer[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"]
    family["ipv4-unicast"] = {"default-originate": {"enabled": True, "route-map": "M"}}
    (why,) = refusals(a_map(last), peer)
    assert "a default route goes out without its changes" in why


def test_on_match_behind_a_deny_is_dropped_with_a_note():
    doc, notes, _ = convert(a_map(entry(10, "deny", **{"exit-policy": "next"})))
    assert statement(doc)["entry"] == [{"name": "10", "action": REJECT}]
    assert notes == ["route-map M entry 10: on-match behind a deny is never read"]


@pytest.mark.parametrize(
    "one, text",
    [
        (entry(10, call="N"), "a call is not converted"),
        (entry(10, **{"exit-policy": "goto", "goto-value": 30}), "a goto is not"),
        (
            entry(10, "deny", sets=[("frr-route-map:set-tag", {"tag": 2})]),
            "a set in an entry that denies",
        ),
    ],
)
def test_what_a_walk_can_not_say(one, text):
    (why,) = refusals(a_map(one, entry(40)))
    assert why.startswith("route-map M entry 10: ") and text in why


# prefix lists


@pytest.mark.parametrize(
    "low, high, want",
    [
        (None, None, {"type": "exact"}),
        (0, 0, {"type": "exact"}),
        (8, None, {"type": "orlonger"}),
        (None, 32, {"type": "orlonger"}),
        (9, None, {"type": "longer"}),
        (9, 32, {"type": "longer"}),
        (None, 24, {"type": "through", "max-length": 24}),
        (8, 24, {"type": "through", "max-length": 24}),
        (16, 24, {"type": "range", "min-length": 16, "max-length": 24}),
        (24, None, {"type": "range", "min-length": 24, "max-length": 32}),
        (24, 24, {"type": "range", "min-length": 24, "max-length": 24}),
    ],
)
def test_the_lengths_of_a_prefix(low, high, want):
    doc, _, _ = convert(
        {FILTER: {"prefix-list": [prefixes(("permit", "10.9.0.0/8", low, high))]}}
    )
    new = dict({"ip-prefix": "10.0.0.0/8"}, **want)
    assert held(doc, "prefix-list", "L") == {"prefix": [new]}


@pytest.mark.parametrize(
    "family, prefix, top", [("ipv4", "0.0.0.0/0", 32), ("ipv6", "::/0", 128)]
)
@pytest.mark.parametrize(
    "low, high, want",
    [
        (None, None, {"type": "exact"}),
        (0, 0, {"type": "exact"}),
        (None, 8, {"type": "through", "max-length": 8}),
        (None, "top", {"type": "orlonger"}),
        (1, None, {"type": "longer"}),
        (8, None, {"type": "range", "min-length": 8, "max-length": "top"}),
    ],
)
def test_the_lengths_of_the_default_route(family, prefix, top, low, high, want):
    lists = [
        prefixes(("permit", prefix, low, top if high == "top" else high), family=family)
    ]
    doc, _, _ = convert({FILTER: {"prefix-list": lists}})
    want = {k: top if v == "top" else v for k, v in want.items()}
    (made,) = held(doc, "prefix-list", "L")["prefix"]
    assert made == dict({"ip-prefix": prefix}, **want)


def test_any_and_a_host():
    lists = [
        prefixes(("permit", "any"), ("permit", "192.0.2.1/32"), ("deny", "any")),
        prefixes(("permit", "any"), name="S", family="ipv6"),
        prefixes(("deny", "10.0.0.0/8"), name="N"),
    ]
    doc, _, _ = convert({FILTER: {"prefix-list": lists}})
    assert held(doc, "prefix-list", "L")["prefix"] == [
        {"ip-prefix": "0.0.0.0/0", "type": "orlonger"},
        {"ip-prefix": "192.0.2.1/32", "type": "exact"},
    ]
    assert held(doc, "prefix-list", "S")["prefix"][0]["ip-prefix"] == "::/0"
    assert held(doc, "prefix-list", "N") == {}
    assert FILTER not in doc


@pytest.mark.parametrize(
    "entries, text",
    [
        (
            [("deny", "10.1.0.0/16"), ("permit", "10.0.0.0/8")],
            "entry 5 denies before entry 10",
        ),
        (
            [("permit", "10.0.0.0/8", None, 24), ("permit", "10.0.0.0/8", None, 16)],
            "entries 5 and 10 are the same prefix",
        ),
        ([("permit", "10.0.0.0/8", 7, 24)], "the lengths 7 to 24"),
    ],
)
def test_a_prefix_list_that_is_no_set(entries, text):
    (why,) = refusals({FILTER: {"prefix-list": [prefixes(*entries)]}})
    assert text in why


def test_a_list_without_an_entry():
    (why,) = refusals({FILTER: {"prefix-list": [{"type": "ipv4", "name": "L"}]}})
    assert "has no entry" in why


def test_one_name_for_both_families():
    both = [
        prefixes(("permit", "10.0.0.0/8")),
        prefixes(("permit", "2001:db8::/32"), family="ipv6"),
    ]
    use = bound("import-prefix-list", "L", "ipv6-unicast")
    maps = a_map(entry(match=[("frr-route-map:ipv4-prefix-list", {"list-name": "L"})]))
    head = "router pim\n rp 192.0.2.1 prefix-list L\nexit\n"
    doc, _, new_head = convert({FILTER: {"prefix-list": both}}, maps, use, head=head)
    assert statement(doc)["entry"][0]["from"] == {"prefix-list": "L-ipv4"}
    peer = doc[VRF][0]["frr-bgp:bgp"]["neighbor"][0]
    assert peer["address-family"]["ipv6-unicast"] == {"import-prefix-list": "L-ipv6"}
    assert " rp 192.0.2.1 prefix-list L-ipv4\n" in new_head
    both.append(prefixes(("permit", "10.0.0.0/8"), name="L-ipv4"))
    why = refusals({FILTER: {"prefix-list": both}}, maps)
    assert any("the new name L-ipv4 of prefix-list L is taken" in w for w in why)


def test_the_list_of_an_rp():
    lists = {
        FILTER: {
            "prefix-list": [
                prefixes(("permit", "224.0.0.0/4"), ("permit", "239.1.0.0/16"))
            ]
        }
    }
    (why,) = refusals(lists, head="router pim\n rp 192.0.2.1 prefix-list L\nexit\n")
    assert "224.0.0.0/4 stands before 239.1.0.0/16" in why
    convert(lists, head="router pim\n ssm prefix-list L\nexit\n")


def test_the_list_of_an_rp_candidate_has_no_deny():
    lists = {
        FILTER: {"prefix-list": [prefixes(("permit", "239.0.0.0/8"), ("deny", "any"))]}
    }
    head = "router pim\n autorp announce 192.0.2.1 prefix-list L\nexit\n"
    (why,) = refusals(lists, head=head)
    assert "a negative prefix" in why


# access lists


def access(*entries, name="A", kind="ipv4"):
    out = [dict({"sequence": n * 5}, **e) for n, e in enumerate(entries, 1)]
    return {FILTER: {"access-list": [{"type": kind, "name": name, "entry": out}]}}


ACL_MATCH = ("frr-route-map:ipv4-address-list", {"list-name": "A"})
ACL_NEXT_HOP = ("frr-route-map:ipv4-next-hop-list", {"list-name": "A"})


def test_an_access_list_becomes_a_prefix_list():
    lists = access(
        {"action": "permit", "ipv4-prefix": "10.0.0.0/8"},
        {"action": "permit", "ipv4-prefix": "192.0.2.0/24", "ipv4-exact-match": True},
        {"action": "permit", "host": "192.0.2.1"},
        {"action": "deny", "any": [None]},
    )
    doc, _, _ = convert(lists, a_map(entry(match=[ACL_MATCH])))
    assert statement(doc)["entry"][0]["from"] == {"prefix-list": "A-acl"}
    assert held(doc, "prefix-list", "A-acl")["prefix"] == [
        {"ip-prefix": "10.0.0.0/8", "type": "orlonger"},
        {"ip-prefix": "192.0.2.0/24", "type": "exact"},
        {"ip-prefix": "192.0.2.1/32", "type": "exact"},
    ]
    # its other readers keep it
    assert doc[FILTER] == lists[FILTER]


@pytest.mark.parametrize(
    "one, text",
    [
        ({"network": {"address": "10.0.0.0", "mask": "0.0.0.255"}}, "a wildcard mask"),
        ({"source-any": [None], "destination-any": [None]}, "a destination"),
        ({"host": "10.0.0.0"}, "a host that is also the address of a network"),
    ],
)
def test_an_access_list_that_is_no_prefix_list(one, text):
    lists = access(dict({"action": "permit"}, **one))
    (why,) = refusals(lists, a_map(entry(match=[ACL_MATCH])))
    assert text in why
    assert convert(lists)[0] == lists


def test_a_host_of_a_next_hop_is_a_host():
    lists = access({"action": "permit", "host": "10.0.0.0"})
    doc, _, _ = convert(lists, a_map(entry(match=[ACL_NEXT_HOP])))
    assert statement(doc)["entry"][0]["from"] == {"next-hop": {"prefix-list": "A-acl"}}


def test_a_mac_list():
    lists = access(
        {"action": "permit", "mac": "00:00:5E:00:01:0a"},
        {"action": "deny", "any": [None]},
        kind="mac",
    )
    match = [(BGP + "mac-address-list", {BGP + "list-name": "A"})]
    doc, _, _ = convert(lists, a_map(entry(match=match)))
    assert statement(doc)["entry"][0]["from"] == {"mac-list": "A"}
    assert held(doc, "mac-list", "A") == {"mac": [{"address": "00:00:5e:00:01:0a"}]}
    assert FILTER not in doc
    lists = access({"action": "permit", "any": [None]}, kind="mac")
    (why,) = refusals(lists)
    assert "a set has no any" in why


# AS paths


def as_paths(*actions):
    entries = [
        {"sequence": n * 5, "action": a, "regex": "_%d_" % (64500 + n)}
        for n, a in enumerate(actions, 1)
    ]
    return {LISTS: {"as-path-list": [{"name": "P", "entry": entries}]}}


def test_an_as_path_list_keeps_order_and_verb():
    match = [(BGP + "as-path-list", {BGP + "list-name": "P"})]
    doc, _, _ = convert(as_paths("deny", "permit"), a_map(entry(match=match)))
    assert statement(doc)["entry"][0]["from"] == {"as-path": {"list": "P"}}
    assert held(doc, "as-path-list", "P")["entry"] == [
        {"name": "5", "action": "deny", "regular-expression": "_64501_"},
        {"name": "10", "action": "permit", "regular-expression": "_64502_"},
    ]


def edit(what, text):
    return [(BGP + "as-path-" + what, {BGP + what + "-as-path": text})]


@pytest.mark.parametrize(
    "what, text, want",
    [
        ("exclude", "all", {"all": [None]}),
        ("exclude", "65010 1.4", {"as-number": [65010, 65540]}),
        ("exclude", "as-path-access-list P", {"list": "P-permits"}),
        ("replace", "any", {"any": [None], "with": "local-as"}),
        ("replace", "any 65020", {"any": [None], "with": 65020}),
        ("replace", "65003", {"as-number": 65003, "with": "local-as"}),
        ("replace", "65003 65004", {"as-number": 65003, "with": 65004}),
        ("replace", "as-path-access-list P 7", {"list": "P-permits", "with": 7}),
    ],
)
def test_ases_taken_out_or_replaced(what, text, want):
    one = a_map(entry(sets=edit(what, text)))
    doc, _, _ = convert(one, bound("export-route-map"), as_paths("deny", "permit"))
    action = statement(doc)["entry"][0]["action"]
    assert action == {"type": "accept", "as-path": {what: want}}
    if "list" in want:
        entries = held(doc, "as-path-list", "P-permits")["entry"]
        assert [e["action"] for e in entries] == ["permit", "permit"]


def test_ases_are_taken_out_for_external_neighbors_alone():
    one = a_map(entry(sets=edit("exclude", "all")))
    doc, notes, _ = convert(one, bound("export-route-map", **{"remote-as": AS}))
    assert statement(doc)["entry"][0]["action"] == ACCEPT
    assert any("does nothing for an internal neighbor" in n for n in notes)
    # the default route is one of this router, whoever gets it
    default = bound()
    default[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"] = {
        "ipv4-unicast": {"default-originate": {"enabled": True, "route-map": "M"}}
    }
    for own in (default, originated()):
        doc, notes, _ = convert(one, own)
        assert statement(doc)["entry"][0]["action"] == ACCEPT
        assert any("a route of this router" in n for n in notes)
    peers = [bound("export-route-map") for _ in range(3)]
    del peers[0][VRF][0]["frr-bgp:bgp"]["neighbor"][0]["remote-as"]
    # another AS on the session, or a member AS, may make it internal
    peers[1] = bound("export-route-map", **{"local-as": {"as-number": 65002}})
    peers[2][VRF][0]["frr-bgp:bgp"]["confederation"] = {"identifier": 65100}
    for peer in peers:
        (why,) = refusals(one, peer)
        assert "works for external neighbors alone" in why


@pytest.mark.parametrize(
    "value, want",
    [
        ({"prepend-as-path": "65000"}, {"as-number": 65000}),
        ({"prepend-as-path": "65000 65000"}, {"as-number": 65000, "repeat": 2}),
        (
            {"prepend-as-path": "65000 65001 65001"},
            {
                "sequence": [
                    {"name": "1", "as-number": 65000},
                    {"name": "2", "as-number": 65001, "repeat": 2},
                ]
            },
        ),
        ({"last-as": 3}, {"last-as": [None], "repeat": 3}),
    ],
)
def test_prepend(value, want):
    sets = [(BGP + "as-path-prepend", {BGP + k: v for k, v in value.items()})]
    doc, _, _ = convert(a_map(entry(sets=sets)))
    assert statement(doc)["entry"][0]["action"]["as-path"] == {"prepend": want}


# communities


def comm_match(how=None, kind="community", name="C"):
    value = {"comm-list-name": name}
    if how:
        value[how] = True
    return [(BGP + "match-" + kind, {BGP + "comm-list": value})]


EXACT = "comm-list-name-exact-match"
ANY = "comm-list-name-any"


@pytest.mark.parametrize(
    "entries, how, want",
    [
        ([("permit", "1:1"), ("permit", "1:2")], None, "any-member"),
        ([("permit", "1:1", "1:2")], None, "all-members"),
        ([("permit", "1:1", "1:2")], EXACT, "exactly-these"),
        ([("permit", "1:1", "1:2")], ANY, "any-member"),
        ([("permit", "1:1"), ("permit", "1:2")], ANY, "any-member"),
    ],
)
def test_a_list_of_communities_that_is_a_set(entries, how, want):
    doc, _, _ = convert(communities(*entries), a_map(entry(match=comm_match(how))))
    asked = statement(doc)["entry"][0]["from"]
    assert asked == {"community": {"list": "C", "match": want}}
    assert held(doc, "community-list", "C") == {"community": [pair("1:1"), pair("1:2")]}


@pytest.mark.parametrize(
    "entries, how, name, word",
    [
        ([("deny", "1:1"), ("permit", "1:2")], None, "C", "all-members"),
        ([("permit", "1:1", "1:2"), ("permit", "1:3")], None, "C", "all-members"),
        ([("permit", "1:1"), ("permit", "1:2")], EXACT, "C-exact", "exactly-these"),
    ],
)
def test_a_list_of_communities_whose_order_counts(entries, how, name, word):
    doc, _, _ = convert(communities(*entries), a_map(entry(match=comm_match(how))))
    called = "community-list-" + name
    assert statement(doc)["entry"][0]["from"] == {"policy": called}
    made = statement(doc, called)
    assert made["default-action"] == REJECT
    for at, (old, new) in enumerate(zip(entries, made["entry"]), 1):
        own = "%s-%d" % (name, at * 5)
        assert new["from"] == {"community": {"list": own, "match": word}}
        assert new["action"]["type"] == ("accept" if old[0] == "permit" else "reject")
        assert held(doc, "community-list", own)["community"] == [
            pair(v) for v in old[1:]
        ]


def test_any_of_a_list_with_a_deny():
    lists = communities(("deny", "1:1"), ("permit", "1:2"))
    (why,) = refusals(lists, a_map(entry(match=comm_match(ANY))))
    assert "the order of the values of the route decides" in why


@pytest.mark.parametrize(
    "pattern, how, want",
    [
        ("1:1", None, "1:1"),
        (".*", None, ".*"),
        ("_65001:1.*", None, "^65001:1"),
        ("_65001:(1|2)_", None, "^65001:(1|2)$"),
        ("^65001:1$", ANY, "^65001:1$"),
        ("65001:.*", ANY, "65001:.*"),
    ],
)
def test_a_pattern_of_one_value(pattern, how, want):
    lists = communities(("permit", pattern), type_="expanded")
    doc, _, _ = convert(lists, a_map(entry(match=comm_match(how))))
    asked = statement(doc)["entry"][0]["from"]
    assert asked == {"community": {"regex-list": "C", "match": "any-member"}}
    assert held(doc, "community-regex-list", "C") == {"regular-expression": [want]}


@pytest.mark.parametrize(
    "pattern, text",
    [
        ("^1:1$", "spans the whole attribute"),
        ("1:1.*2:2", "can match across two values"),
        ("1:[^1]", "can match across two values"),
        ("1:1 2:2", "can match across two values"),
        ("1:1_2:2", "_ stands inside"),
        ("_1*_", "also takes a route without a value"),
    ],
)
def test_a_pattern_over_the_whole_attribute(pattern, text):
    lists = communities(("permit", pattern), type_="expanded")
    (why,) = refusals(lists, a_map(entry(match=comm_match())))
    assert text in why


def test_both_modifiers_of_a_list():
    match = comm_match()
    match[0][1][BGP + "comm-list"].update({EXACT: True, ANY: True})
    (why,) = refusals(communities(("permit", "1:1")), a_map(entry(match=match)))
    assert "exact-match beside any" in why


def test_values_taken_off():
    sets = [(BGP + "comm-list-delete", {BGP + "comm-list-name-delete": "C"})]
    lists = communities(("deny", "1:1"), ("permit", "1:1", "1:2"))
    doc, _, _ = convert(lists, a_map(entry(sets=sets)))
    action = statement(doc)["entry"][0]["action"]
    assert action["community"] == {"remove": {"list": "C-off"}}
    assert held(doc, "community-list", "C-off") == {"community": [pair("1:2")]}
    lists = communities(("permit", "^1:1$"), type_="expanded")
    doc, _, _ = convert(lists, a_map(entry(sets=sets)))
    action = statement(doc)["entry"][0]["action"]
    assert action["community"] == {"remove": {"regex-list": "C"}}
    lists = communities(("deny", "^1:1$"), ("permit", "1"), type_="expanded")
    (why,) = refusals(lists, a_map(entry(sets=sets)))
    assert "patterns have no order" in why


@pytest.mark.parametrize("how, word", [("add", "add"), ("replace", "set")])
def test_the_values_of_a_list_added(how, word):
    sets = [(BGP + "comm-list-" + how, {BGP + "comm-list-name-" + how: "C"})]
    lists = communities(("deny", "1:1"), ("permit", "1:1", "1:2"))
    doc, _, _ = convert(lists, a_map(entry(sets=sets)))
    action = statement(doc)["entry"][0]["action"]
    assert action["community"] == {word: {"list": "C-on"}}
    assert held(doc, "community-list", "C-on") == {
        "community": [pair("1:1"), pair("1:2")]
    }


@pytest.mark.parametrize(
    "clause, value, want",
    [
        (
            "set-community",
            {"community-string": "65001:1 no-export 65535:65282"},
            {
                "community": {
                    "set": {
                        "community": [pair("65001:1")],
                        "well-known": ["no-export", "no-advertise"],
                    }
                }
            },
        ),
        (
            "set-community",
            {"community-string": "0:67 additive"},
            {"community": {"add": {"community": [pair("0:67")]}}},
        ),
        (
            "set-community",
            {"community-none": True},
            {"community": {"remove": {"all": [None]}}},
        ),
        (
            "set-large-community",
            {"large-community-string": "1:2:3"},
            {"large-community": {"set": {"large-community": [triple("1:2:3")]}}},
        ),
        (
            "set-extcommunity-rt",
            {"extcommunity-rt": "65001:200 70000:1 192.0.2.1:5"},
            {
                "extended-community": {
                    "add": {
                        "route-target": {
                            "as2": [{"global-admin": 65001, "local-admin": 200}],
                            "as4": [{"global-admin": 70000, "local-admin": 1}],
                            "ipv4": [{"global-admin": "192.0.2.1", "local-admin": 5}],
                        }
                    }
                }
            },
        ),
        (
            "set-extcommunity-nt",
            {"extcommunity-nt": "192.0.2.1:0"},
            {
                "extended-community": {
                    "add": {"node-target": {"router-id": ["192.0.2.1"]}}
                }
            },
        ),
        (
            "set-extcommunity-color",
            {"extcommunity-color": "00:5 01:100 01:1"},
            {
                "extended-community": {
                    "add": {
                        "color": [5],
                        "raw": [
                            {
                                "type": "0x03",
                                "sub-type": "0x0b",
                                "value": ["0x400000000001", "0x400000000064"],
                            }
                        ],
                    }
                }
            },
        ),
        (
            "set-extcommunity-lb",
            {
                "extcommunity-lb": {
                    "lb-type": "explicit-bandwidth",
                    "bandwidth": 400000,
                    "two-octet-as-specific": True,
                }
            },
            {
                "extended-community": {
                    "link-bandwidth": {
                        "type": "value",
                        "bandwidth": 400000,
                        "non-transitive": [None],
                    }
                }
            },
        ),
        (
            "set-extcommunity-none",
            {"extcommunity-none": True},
            {"extended-community": {"remove": {"all": [None]}}},
        ),
        (
            "set-local-preference",
            {"local-pref": "+10"},
            {"local-preference": {"add": 10}},
        ),
        (
            "set-local-preference",
            {"local-pref": "-10"},
            {"local-preference": {"subtract": 10}},
        ),
        (
            "set-local-preference",
            {"local-pref": "200"},
            {"local-preference": {"set": 200}},
        ),
        ("aigp-metric", {"aigp-metric": "igp-metric"}, {"aigp-metric": {"set": "igp"}}),
        ("aigp-metric", {"aigp-metric": "72"}, {"aigp-metric": {"set": "72"}}),
        ("weight", {"weight": 7}, {"weight": 7}),
        (
            "atomic-aggregate",
            {"atomic-aggregate": [None]},
            {"atomic-aggregate": [None]},
        ),
    ],
)
def test_the_typed_values_of_bgp(clause, value, want):
    sets = [(BGP + clause, {BGP + k: v for k, v in value.items()})]
    doc, _, _ = convert(a_map(entry(sets=sets)))
    action = statement(doc)["entry"][0]["action"]
    action.pop("type")
    assert action == want


@pytest.mark.parametrize(
    "clause, value, text",
    [
        ("aigp-metric", {"aigp-metric": "12x"}, "is not a number"),
        ("aigp-metric", {"aigp-metric": "+7"}, "no route without the attribute"),
        ("set-local-preference", {"local-pref": "+0"}, "add 0"),
        ("set-community", {"community-string": "blue"}, "the community 'blue'"),
        ("as-path-prepend", {"prepend-as-path": "{1,2}"}, "is not an AS number"),
        (
            "set-extcommunity-lb",
            {
                "extcommunity-lb": {
                    "lb-type": "explicit-bandwidth",
                    "bandwidth": 0,
                }
            },
            "the bandwidth 0",
        ),
    ],
)
def test_a_text_without_a_typed_form(clause, value, text):
    sets = [(BGP + clause, {BGP + k: v for k, v in value.items()})]
    (why,) = refusals(a_map(entry(sets=sets)))
    assert text in why


@pytest.mark.parametrize(
    "value, want",
    [
        ({"value": 0}, {"set": 0}),
        ({"add-metric": 5}, {"add": 5}),
        ({"use-igp": True}, {"set": "igp"}),
        ({"subtract-round-trip-time": True}, {"subtract": "round-trip-time"}),
    ],
)
def test_the_metric(value, want):
    doc, _, _ = convert(a_map(entry(sets=[("frr-route-map:set-metric", value)])))
    assert statement(doc)["entry"][0]["action"]["metric"] == want


OSPF = "router ospf\n redistribute static route-map M\nexit\n"


@pytest.mark.parametrize("low, high", [(70, 7), (7, 7), (7, 70)])
def test_the_bounds_of_a_metric(low, high):
    minimum = ("frr-route-map:set-min-metric", {"min-metric": low})
    maximum = ("frr-route-map:set-max-metric", {"max-metric": high})
    both = a_map(entry(sets=[minimum, maximum]))
    if low > high:
        (why,) = refusals(both, head=OSPF)
        assert "a minimum above the maximum" in why
        both = a_map(
            entry(10, sets=[minimum], **{"exit-policy": "next"}),
            entry(20, sets=[maximum]),
        )
    convert(both, head=OSPF)


def test_the_metric_of_ospf():
    zero = a_map(entry(sets=[("frr-route-map:set-metric", {"value": 0})]))
    (why,) = refusals(zero, head=OSPF)
    assert "0 is dropped by OSPF" in why
    one = ("frr-route-map:set-metric", {"add-metric": 1})
    twice = a_map(
        entry(10, sets=[one], **{"exit-policy": "next"}), entry(20, sets=[one])
    )
    (why,) = refusals(twice, head=OSPF)
    assert "both change the metric" in why
    seven = ("frr-route-map:set-metric", {"value": 7})
    onto = a_map(
        entry(10, sets=[seven], **{"exit-policy": "next"}), entry(20, sets=[one])
    )
    (why,) = refusals(onto, head=OSPF)
    assert "both change the metric" in why
    over = a_map(
        entry(10, sets=[one], **{"exit-policy": "next"}), entry(20, sets=[seven])
    )
    convert(over, head=OSPF)
    convert(twice)


@pytest.mark.parametrize(
    "router, value, text",
    [
        ("ospf", {"value": 16777216}, "a metric of OSPF is at most 16777215"),
        ("ospf", {"use-round-trip-time": True}, "a metric of OSPF is a number"),
        ("isis A", {"add-metric": 1}, "a metric of ISIS is set, not changed"),
        ("isis A", {"value": 4261412865}, "a metric of ISIS is at most 4261412864"),
    ],
)
def test_the_metrics_that_a_protocol_does_not_take(router, value, text):
    one = a_map(entry(sets=[("frr-route-map:set-metric", value)]))
    line = "redistribute ipv4 static level-2 route-map M"
    if router == "ospf":
        line = "redistribute static route-map M"
    (why,) = refusals(one, head="router %s\n %s\nexit\n" % (router, line))
    assert text in why


def set_text(text):
    return (BGP + "set-community", {BGP + "community-string": text})


def set_list(how):
    return (BGP + "comm-list-" + how, {BGP + "comm-list-name-" + how: "C"})


def test_two_changes_of_the_communities_in_one_entry():
    lists = communities(("permit", "1:1"))

    def became(*sets):
        doc, notes, _ = convert(lists, a_map(entry(sets=sets)))
        return statement(doc)["entry"][0]["action"]["community"], notes

    values = {"community": [pair("1:2")]}
    # taken off first, then added
    got, _ = became(set_list("delete"), set_text("1:2 additive"))
    assert got == {"remove": {"list": "C"}, "add": values}
    # what is set replaces what was left
    got, notes = became(set_list("delete"), set_text("1:2"))
    assert got == {"set": values}
    assert any("the set replaces what is left" in n for n in notes)
    # and what is added goes on top of it
    got, _ = became(set_text("1:2"), set_list("add"))
    assert got == {"set": dict({"list": "C"}, **values)}
    (why,) = refusals(lists, a_map(entry(sets=[set_text("1:2"), set_list("replace")])))
    assert "two sets of the community" in why
    other = {BGP + "comm-list-name-add": "D"}
    sets = [set_list("replace"), (BGP + "comm-list-add", other)]
    more = communities(("permit", "1:3"), name="D")
    (why,) = refusals(lists, more, a_map(entry(sets=sets)))
    assert "two lists for the community" in why


def test_the_next_hop_of_a_route():
    lists = {FILTER: {"prefix-list": [prefixes(("permit", "192.0.2.0/24", None, 32))]}}
    match = [("frr-route-map:ipv4-next-hop-prefix-list", {"list-name": "L"})]
    one = a_map(entry(match=match))
    doc, _, _ = convert(lists, one, bound())
    assert statement(doc)["entry"][0]["from"] == {"next-hop": {"prefix-list": "L"}}
    lists = {FILTER: {"prefix-list": [prefixes(("permit", "any"))]}}
    (why,) = refusals(lists, one, bound())
    assert "also takes 0.0.0.0" in why


def test_a_blackhole():
    kind = {"ipv4-next-hop-type": "blackhole"}
    one = a_map(entry(match=[("frr-route-map:ipv4-next-hop-type", kind)]))
    use = originated()
    (why,) = refusals(one, use)
    assert "a route without a next hop counts as a blackhole today" in why
    family = {"redistribute": [{"protocol": "static", "route-map": "M"}]}
    use[VRF][0]["frr-bgp:bgp"]["address-family"] = {"ipv4-unicast": family}
    doc, _, _ = convert(one, use)
    assert statement(doc)["entry"][0]["from"] == {"next-hop": {"type": "blackhole"}}


def test_the_global_next_hop_beside_the_link_local_one():
    value = {BGP + "ipv6-address": "2001:db8::1"}
    one = a_map(entry(sets=[(BGP + "ipv6-nexthop-global", value)]))
    (why,) = refusals(one, bound(family="ipv6-unicast"))
    assert "the link-local next hop of the neighbor stays beside it today" in why
    doc, _, _ = convert(one, bound("export-route-map", family="ipv6-unicast"))
    action = statement(doc)["entry"][0]["action"]
    assert action["next-hop"] == {"ipv6-global": "2001:db8::1"}


def test_two_words_for_the_next_hop():
    sets = [
        ("frr-route-map:ipv4-next-hop", {"ipv4-address": "192.0.2.1"}),
        (BGP + "set-ipv4-nexthop", {BGP + "ipv4-nexthop": "unchanged"}),
    ]
    (why,) = refusals(a_map(entry(sets=sets)), bound("export-route-map"))
    assert "two words for the next hop" in why


def test_what_reads_what_another_change_wrote():
    sets = [
        ("frr-route-map:set-metric", {"use-aigp": True}),
        (BGP + "aigp-metric", {BGP + "aigp-metric": "5"}),
    ]
    (why,) = refusals(a_map(entry(sets=sets)))
    assert "the metric from the AIGP metric beside a change of it" in why
    sets = [
        (BGP + "set-evpn-gateway-ip-ipv4", {BGP + "evpn-gateway-ip-ipv4": "192.0.2.1"}),
        (
            BGP + "set-extcommunity-evpn-rmac",
            {BGP + "extcommunity-evpn-rmac": "02:00:00:00:00:01"},
        ),
    ]
    (why,) = refusals(a_map(entry(sets=sets)))
    assert "a gateway IP beside a router MAC" in why


def tenant(family="ipv4"):
    "A tenant whose prefix routes of family pass the map M."
    routes = {family: {"advertise": "enable", "export-route-map": "M"}}
    domain = {"name": "dc", "evpn": {"l3vni": 4000, "ip-prefix-routes": routes}}
    shared = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    vrf = {"name": "default", "type": "shared"}
    vrf["frr-services:l3vpn"] = {"domain": [domain]}
    return {VRF: [vrf], "frr-services:services": {"domain": [shared]}}


def test_the_gateway_of_a_prefix_route():
    value = {BGP + "evpn-gateway-ip-ipv4": "192.0.2.1"}
    one = a_map(entry(sets=[(BGP + "set-evpn-gateway-ip-ipv4", value)]))
    doc, _, _ = convert(one, tenant())
    action = statement(doc)["entry"][0]["action"]
    assert action["evpn"] == {"gateway-ip": "192.0.2.1"}
    (domain,) = doc[VRF][0]["frr-services:l3vpn"]["domain"]
    assert domain["evpn"]["ip-prefix-routes"] == {
        "ipv4": {"advertise": "enable", "export-policy": ["M"]}
    }
    (why,) = refusals(one, tenant("ipv6"))
    assert "a gateway IP of ipv4 at ip-prefix-routes ipv6-unicast" in why
    doc, _, _ = convert(one, bound("export-route-map", family="l2vpn-evpn"))
    asks = {"route-type": ["ip-prefix"], "ip-family": "ipv4"}
    assert statement(doc)["entry"][0]["from"] == {"evpn": asks}


def test_aliases():
    lists = {
        LISTS: {
            "community-alias": [dict({"alias": "CUST"}, **pair("65535:65281"))],
            "large-community-alias": [dict({"alias": "BIG"}, **triple("1:2:3"))],
        }
    }
    match = [(BGP + "match-alias", {BGP + "alias": "CUST"})]
    doc, _, _ = convert(lists, a_map(entry(match=match)))
    assert statement(doc)["entry"][0]["from"] == {"community-alias": "CUST"}
    assert held(doc, "community-alias", "CUST") == {
        "value": {"well-known": ["no-export"]}
    }
    assert held(doc, "large-community-alias", "BIG") == {
        "value": {"large-community": [triple("1:2:3")]}
    }


# the word for the neighbor


def peer_match(which, **value):
    return [(BGP + which, {BGP + k.replace("_", "-"): v for k, v in value.items()})]


GROUP = {"group": [{"name": "G"}]}


def test_the_neighbor_by_the_binding():
    match = peer_match("peer", peer_interface="G")
    for leaf, word in (
        ("import-route-map", "received-from"),
        ("export-route-map", "sent-to"),
    ):
        use = bound(leaf)
        use[VRF][0]["frr-bgp:bgp"].update(GROUP)
        doc, _, _ = convert(a_map(entry(match=match)), use)
        assert statement(doc)["entry"][0]["from"] == {word: {"group": "G"}}
    use = bound("export-route-map")
    source = peer_match("src-peer", src_peer_ipv4_address="192.0.2.9")
    doc, _, _ = convert(a_map(entry(match=source)), use)
    assert statement(doc)["entry"][0]["from"] == {
        "received-from": {"address": "192.0.2.9"}
    }


def test_a_neighbor_that_can_not_be_said():
    one = a_map(entry(match=peer_match("peer", peer_ipv4_address="192.0.2.9")))
    (why,) = refusals(one, bound("export-route-map"))
    assert "the address of a receiver matches no route today" in why
    (why,) = refusals(one)
    assert "the map is bound nowhere" in why
    both = bound("export-route-map")
    family = both[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"]
    family["ipv4-unicast"]["import-route-map"] = "M"
    (why,) = refusals(one, both)
    assert "the receiver at one binding" in why
    one = a_map(entry(match=peer_match("peer", peer_interface="nobody")))
    (why,) = refusals(one, bound())
    assert "nobody is no neighbor" in why


def test_the_routes_of_this_router():
    one = a_map(entry(match=peer_match("peer", peer_local=True)))
    doc, notes, _ = convert(one, originated())
    assert statement(doc)["entry"] == [{"name": "10", "action": ACCEPT}]
    assert any(
        "match peer local is true for every route of network" in n for n in notes
    )
    (why,) = refusals(one, bound())
    assert "pass no such binding" in why


def test_the_routes_of_this_router_behind_a_default_route():
    "The condition is asked about the routes of the table there."
    one = a_map(entry(match=peer_match("peer", peer_local=True)))
    use = bound()
    neighbor = use[VRF][0]["frr-bgp:bgp"]["neighbor"]
    default = {"default-originate": {"enabled": True, "route-map": "M"}}
    neighbor[0]["address-family"] = {"ipv4-unicast": default}
    doc, _, _ = convert(one, use)
    asked = statement(doc)["entry"][0]["from"]
    assert asked == {"received-from": {"this-router": [None]}}
    use = originated()
    use[VRF][0]["frr-bgp:bgp"]["neighbor"] = neighbor
    (why,) = refusals(one, use)
    assert "every route at one binding" in why


def leaked(*more, name="M"):
    "The import of VPN routes into an instance, and the families more beside it."
    leak = {"vpn-leaking": {"import-route-map": name}}
    bgp = {"autonomous-system": AS, "address-family": {"ipv4-unicast": leak}}
    if more:
        families = {family: {"import-route-map": name} for family in more}
        bgp["neighbor"] = [
            {"address": "192.0.2.2", "remote-as": 65002, "address-family": families}
        ]
    return {VRF: [{"name": "default", "frr-bgp:bgp": bgp}]}


def test_the_dataplane_of_a_path_that_a_vrf_imports():
    "The path is one of the VPN table, and the policy is asked for unicast."
    one = a_map(
        entry(match=[(BGP + "match-vpn-dataplane", {BGP + "vpn-dataplane": "mpls"})])
    )
    for use in (leaked(), leaked("ipv4-vpn")):
        doc, _, _ = convert(one, use)
        assert statement(doc)["entry"][0]["from"] == {"vpn-dataplane": "mpls"}
    # the same map at unicast routes, which have no such dataplane
    (why,) = refusals(one, leaked("ipv4-unicast"))
    assert "route-map M entry 10" in why
    assert "never at import-policy ipv4-unicast" in why
    assert "a route-map of its own" in why


def asked_by_an_aggregate(leaf="suppress-route-map"):
    family = {"ipv4-unicast": {"aggregate": [{"prefix": "10.0.0.0/8", leaf: "M"}]}}
    bgp = {"autonomous-system": AS, "address-family": family}
    return {VRF: [{"name": "default", "frr-bgp:bgp": bgp}]}


EVERY = "was true for every route there"
NO_ROUTE = "was true for no route there"
SAME = "had the same answer for every route there"


@pytest.mark.parametrize(
    "match, was",
    [
        (("frr-route-map:ipv4-next-hop-list", {"list-name": "A4"}), SAME),
        ((BGP + "match-local-preference", {BGP + "local-preference": 0}), EVERY),
        ((BGP + "match-local-preference", {BGP + "local-preference": 9}), NO_ROUTE),
        ((BGP + "match-origin", {BGP + "origin": "igp"}), EVERY),
        ((BGP + "match-origin", {BGP + "origin": "egp"}), NO_ROUTE),
        (("frr-route-map:match-metric", {"metric": 0}), EVERY),
        (("frr-route-map:match-metric", {"metric": 7}), NO_ROUTE),
        (("frr-route-map:match-tag", {"tag": 7}), NO_ROUTE),
        ((BGP + "match-community", {BGP + "comm-list": {"comm-list-name": "C"}}), SAME),
    ],
)
def test_the_suppress_map_sees_an_empty_route(match, was):
    lists = [guard_lists(), communities(("permit", "1:1"))]
    (why,) = refusals(*lists, a_map(entry(match=[match])), asked_by_an_aggregate())
    assert "route-map M entry 10" in why
    assert "suppress-policy ipv4-unicast sees no attribute of the route today" in why
    assert was in why


def at_a_place(place, family="ipv4-unicast"):
    "The map M at a place that makes, leaks or asks for routes."
    one = {"prefix": "10.0.0.0/8", "route-map": "M"}
    inside = {
        "network": {"network": [one]},
        "aggregate": {"aggregate": [one]},
        "redistribute": {"redistribute": [{"protocol": "static", "route-map": "M"}]},
        "vpn-leaking-export": {"vpn-leaking": {"export-route-map": "M"}},
    }[place]
    bgp = {"autonomous-system": AS, "address-family": {family: inside}}
    return {VRF: [{"name": "default", "frr-bgp:bgp": bgp}]}


OF_A_VRF = (BGP + "source-vrf", {BGP + "source-vrf": "default"})
STATIC = (BGP + "source-protocol", {BGP + "source-protocol": "static"})
LINK = ("frr-route-map:interface", {"interface": "eth0"})


@pytest.mark.parametrize(
    "place, match",
    [
        (place, match)
        for place in ("network", "aggregate")
        for match in (OF_A_VRF, STATIC, LINK)
    ]
    + [("redistribute", OF_A_VRF), ("vpn-leaking-export", OF_A_VRF)],
)
def test_a_condition_on_what_no_route_has_there(place, match):
    (why,) = refusals(a_map(entry(match=[match])), at_a_place(place))
    assert "route-map M entry 10" in why
    assert "is refused at %s ipv4-unicast" % place in why
    assert "no route has it there, the entry was never true" in why


def test_the_interface_of_a_route_to_redistribute():
    doc, _, _ = convert(a_map(entry(match=[LINK])), at_a_place("redistribute"))
    assert statement(doc)["entry"][0]["from"] == {"next-hop": {"interface": "eth0"}}


@pytest.mark.parametrize("place", ["aggregate", "redistribute", "vpn-leaking-export"])
def test_the_dataplane_where_the_path_is_of_no_vpn(place):
    "The entry is for no route there, before and afterwards."
    match = (BGP + "match-vpn-dataplane", {BGP + "vpn-dataplane": "mpls"})
    doc, _, _ = convert(a_map(entry(match=[match])), at_a_place(place))
    assert statement(doc)["entry"][0]["from"] == {
        "vpn-dataplane": "mpls",
        "family": ["ipv4-vpn", "ipv6-vpn", "l2vpn-evpn"],
    }


def test_the_places_that_have_no_other_vrf():
    refused, _ = policyplaces.refused_leaves()
    families = {
        family
        for (place, family), leaves in refused.items()
        if place == "condition-policy" and "from/source-vrf" in leaves
    }
    assert families == {"ipv4-multicast", "ipv6-multicast", "l2vpn-evpn"}


NEXT_HOP4 = ("frr-route-map:ipv4-next-hop", {"ipv4-address": "192.0.2.9"})
UNCHANGED = (BGP + "set-ipv4-nexthop", {BGP + "ipv4-nexthop": "unchanged"})
SELF = (BGP + "set-ipv4-nexthop", {BGP + "ipv4-nexthop": "peer-address"})
GLOBAL6 = (BGP + "ipv6-nexthop-global", {BGP + "ipv6-address": "2001:db8::9"})
LOCAL6 = ("frr-route-map:ipv6-next-hop", {"ipv6-address": "fe80::9"})
SELF6 = (BGP + "ipv6-peer-address", {BGP + "preference": True})
ENCAPSULATION = BGP + "l3vpn-nexthop-encapsulation"


def preference(text):
    return (BGP + "set-local-preference", {BGP + "local-pref": text})


def encapsulation(word):
    return (BGP + "set-l3vpn-nexthop-encapsulation", {ENCAPSULATION: word})


@pytest.mark.parametrize(
    "one, two, family, text",
    [
        (NEXT_HOP4, UNCHANGED, "ipv4-unicast", "what the first one said stays"),
        (UNCHANGED, SELF, "ipv4-unicast", "what the first one said stays"),
        (SELF, NEXT_HOP4, "ipv4-unicast", "what the first one said stays"),
        (GLOBAL6, SELF6, "ipv6-unicast", "what the first one said stays"),
        (SELF6, LOCAL6, "ipv6-unicast", "what the first one said stays"),
        (GLOBAL6, LOCAL6, "ipv6-unicast", None),
        (NEXT_HOP4, NEXT_HOP4, "ipv4-unicast", None),
        (preference("-70"), preference("+70"), None, "0 counts as none"),
        (preference("0"), preference("-70"), None, "0 counts as none"),
        (preference("-70"), preference("70"), None, None),
        (preference("+70"), preference("+70"), None, None),
        (encapsulation("gre"), encapsulation("gretap"), "import", "both count"),
        (encapsulation("gre"), encapsulation("gre"), "import", None),
    ],
)
def test_an_action_behind_one_that_goes_on(one, two, family, text):
    use = bound(
        "export-route-map", family=family or "ipv4-unicast", **{"remote-as": AS}
    )
    if family == "import":
        use = bound(family="ipv4-vpn")
    both = [
        entry(sets=[one], **{"exit-policy": "next"}),
        entry(20, sets=[two]),
    ]
    if text is None:
        convert(a_map(*both), use)
        return
    (why,) = refusals(a_map(*both), use)
    assert text in why
    # the first one ends the walk
    ends = entry(match=[("frr-route-map:match-tag", {"tag": 1})], sets=[one])
    convert(a_map(ends, both[1]), use)
    # and the one that goes on stands behind it
    goes_on = entry(20, sets=[two], **{"exit-policy": "next"})
    convert(a_map(ends, goes_on, entry(30)), use)


@pytest.mark.parametrize(
    "asked",
    [
        (BGP + "ipv6-nexthop", {BGP + "ipv6-address": "2001:db8::9"}),
        ("frr-route-map:interface", {"interface": "eth0"}),
        ("frr-route-map:ipv4-next-hop-prefix-list", {"list-name": "L4"}),
    ],
)
def test_the_next_hop_that_an_entry_before_set(asked):
    entries = [
        entry(sets=[NEXT_HOP4], **{"exit-policy": "next"}),
        entry(20, match=[asked]),
    ]
    use = at_a_place("redistribute") if "interface" in asked[0] else bound()
    (why,) = refusals(guard_lists(), a_map(*entries), use)
    assert "the next hop that an entry before it set" in why
    entries[0].pop("exit-policy")
    entries[0]["match-condition"] = entry(
        match=[("frr-route-map:match-tag", {"tag": 1})]
    )["match-condition"]
    convert(guard_lists(), a_map(*entries), use)


L3VNI = (BGP + "set-evpn-l3vni", {BGP + "evpn-l3vni": 5010})
NO_COMMUNITY = (BGP + "set-extcommunity-none", {BGP + "extcommunity-none": True})


@pytest.mark.parametrize(
    "later",
    [
        entry(20, sets=[L3VNI]),
        entry(
            20, match=[(BGP + "match-vpn-dataplane", {BGP + "vpn-dataplane": "vxlan"})]
        ),
        entry(20, match=[(BGP + "evpn-l3vni", {BGP + "evpn-l3vni": 5010})]),
    ],
)
def test_the_encapsulation_that_goes_with_the_communities(later):
    "A label is a VNI or not by it, and a policy reads it anew."
    first = entry(sets=[NO_COMMUNITY], **{"exit-policy": "next"})
    use = bound(family="l2vpn-evpn")
    (why,) = refusals(a_map(first, later), use)
    assert "the encapsulation that goes with the extended communities" in why
    convert(a_map(later), use)
    # the first one ends the walk
    ends = entry(match=[("frr-route-map:match-tag", {"tag": 1})], sets=[NO_COMMUNITY])
    convert(a_map(ends, later), use)
    if "set-action" in later:
        (why,) = refusals(a_map(entry(sets=[NO_COMMUNITY, L3VNI])), use)
        assert "the encapsulation that goes with the extended communities" in why


def test_the_router_mac_that_goes_with_the_communities():
    "Today the route keeps the one that an entry before gave it."
    mac = {BGP + "extcommunity-evpn-rmac": "02:00:00:00:00:01"}
    first = entry(
        match=[TYPE_PREFIX],
        sets=[(BGP + "set-extcommunity-evpn-rmac", mac)],
        **{"exit-policy": "next"}
    )
    use = bound(family="l2vpn-evpn")
    (why,) = refusals(a_map(first, entry(20, sets=[NO_COMMUNITY])), use)
    assert "the router MAC goes with them" in why
    convert(a_map(first, entry(20)), use)


TAG = ("frr-route-map:match-tag", {"tag": 1})
ONE_MORE = ("frr-route-map:set-metric", {"add-metric": 1})
AT_LEAST = ("frr-route-map:set-min-metric", {"min-metric": 5})
RM_HOPS = "frr-route-map:ipv4-next-hop-prefix-list"


@pytest.mark.parametrize(
    "one, two, use, head",
    [
        ([NEXT_HOP4], {"sets": [UNCHANGED]}, bound("export-route-map"), ""),
        ([NEXT_HOP4], {"match": [(RM_HOPS, {"list-name": "L4"})]}, bound(), ""),
        ([preference("0")], {"sets": [preference("-70")]}, bound(), ""),
        ([NO_COMMUNITY], {"sets": [L3VNI]}, bound(family="l2vpn-evpn"), ""),
        ([ONE_MORE], {"sets": [ONE_MORE]}, {}, OSPF),
        ([AT_LEAST], {"sets": [ONE_MORE]}, {}, OSPF),
    ],
)
def test_an_entry_that_no_route_comes_to(one, two, use, head):
    "What an entry says that stands behind the end of every walk changes nothing."
    goes_on = {"exit-policy": "next"}
    later = entry(30, **two)

    def refused(*entries):
        text, result = topolicy.convert_text(
            section(merged(guard_lists(), a_map(*entries), use), head)
        )
        assert (text is None) == bool(result.refusals)
        return bool(result.refusals)

    first = entry(10, sets=one, **goes_on)
    assert refused(first, later)
    # some routes pass the entry between them, or all of them do
    assert refused(first, entry(20, match=[TAG]), later)
    assert refused(first, entry(20, "deny", match=[TAG]), later)
    assert refused(first, entry(20, **goes_on), later)
    # none does, in the order of the numbers
    assert not refused(first, entry(20), later)
    assert not refused(first, entry(20, "deny"), later)
    assert not refused(first, entry(20, "deny", **goes_on), later)
    assert not refused(later, first, entry(20))
    # none comes to the first one
    assert not refused(entry(5), first, later)


def test_the_igp_metric_beside_a_change_of_the_metric():
    "A route without one gives its metric, which is changed behind it today."
    igp = (BGP + "aigp-metric", {BGP + "aigp-metric": "igp-metric"})
    metric = ("frr-route-map:set-metric", {"value": 7})
    (why,) = refusals(a_map(entry(sets=[igp, metric])), bound())
    assert "the AIGP metric from the IGP beside a change of the metric" in why
    convert(a_map(entry(sets=[igp])), bound())


TYPE_PREFIX = (BGP + "evpn-route-type", {BGP + "evpn-route-type": "prefix"})


@pytest.mark.parametrize(
    "match, sets, text",
    [
        (
            [
                ("frr-route-map:ipv4-next-hop-list", {"list-name": "A4"}),
                (BGP + "ipv4-nexthop", {BGP + "ipv4-address": "192.0.2.9"}),
            ],
            [],
            "two conditions on the next hop",
        ),
        (
            [
                (BGP + "ip-route-source", {BGP + "list-name": "A4"}),
                (BGP + "peer", {BGP + "peer-ipv4-address": "192.0.2.9"}),
            ],
            [],
            "two conditions on the neighbor",
        ),
        (
            [
                (BGP + "ip-route-source", {BGP + "list-name": "A4"}),
                (BGP + "evpn-l3vni", {BGP + "evpn-l3vni": 5010}),
            ],
            [],
            "no route is of the family",
        ),
        (
            [
                (BGP + "evpn-rt2-mpls-label1", {BGP + "evpn-rt2-mpls-label1": 300}),
                TYPE_PREFIX,
            ],
            [],
            "no route is of the type",
        ),
        (
            [
                (BGP + "evpn-rt2-mpls-label1", {BGP + "evpn-rt2-mpls-label1": 300}),
                (BGP + "evpn-rt5-mpls-label", {BGP + "evpn-rt5-mpls-label": 300}),
            ],
            [],
            "no route is of the type",
        ),
        (
            [TYPE_PREFIX],
            [(BGP + "set-evpn-l2vni", {BGP + "evpn-l2vni": 5010})],
            "no route is of the type",
        ),
        (
            [],
            [
                (BGP + "set-evpn-l2vni", {BGP + "evpn-l2vni": 5010}),
                (BGP + "set-evpn-rt2-mpls-label1", {BGP + "evpn-rt2-mpls-label1": 300}),
            ],
            "two changes of one label",
        ),
        (
            [],
            [
                L3VNI,
                (BGP + "set-evpn-rt5-mpls-label", {BGP + "evpn-rt5-mpls-label": 300}),
            ],
            "two changes of one label",
        ),
        (
            [],
            [
                (BGP + "as-path-exclude", {BGP + "exclude-as-path": "all"}),
                (BGP + "as-path-prepend", {BGP + "last-as": 2}),
            ],
            "behind the exclude of all",
        ),
        (
            [],
            [
                (BGP + "as-path-exclude", {BGP + "exclude-as-path": "all"}),
                (BGP + "as-path-replace", {BGP + "replace-as-path": "65003"}),
            ],
            "behind the exclude of all",
        ),
    ],
)
def test_an_entry_that_the_schema_does_not_take(match, sets, text):
    family = "l2vpn-evpn" if "evpn" in str([match, sets]) else "ipv4-unicast"
    data = merged(guard_lists(), a_map(entry(match=match, sets=sets)))
    (why,) = refusals(data, bound(family=family))
    assert text in why
    # each alone stands
    for one in [entry(match=[m]) for m in match] + [entry(sets=[s]) for s in sets]:
        convert(guard_lists(), a_map(one), bound(family=family))


def test_a_list_beside_the_interface_of_a_neighbor():
    use = bound()
    bgp = use[VRF][0]["frr-bgp:bgp"]
    bgp["interface-neighbor"] = [{"interface": "eth7", "remote-as": 65002}]
    match = [
        (BGP + "ip-route-source", {BGP + "list-name": "A4"}),
        (BGP + "peer", {BGP + "peer-interface": "eth7"}),
    ]
    (why,) = refusals(guard_lists(), a_map(entry(match=match)), use)
    assert "two conditions on the neighbor" in why
    convert(guard_lists(), a_map(entry(match=match[1:])), use)


def test_two_conditions_that_a_route_can_have():
    vni = (BGP + "evpn-l3vni", {BGP + "evpn-l3vni": 5010})
    convert(a_map(entry(match=[vni, TYPE_PREFIX])), bound(family="l2vpn-evpn"))
    hop = ("frr-route-map:ipv4-next-hop-list", {"list-name": "A4"})
    convert(guard_lists(), a_map(entry(match=[hop, LINK])), at_a_place("redistribute"))


def test_no_community_of_a_list_is_left_behind_none():
    entries = entry(
        sets=[
            (BGP + "set-extcommunity-none", {BGP + "extcommunity-none": True}),
            (BGP + "extended-comm-list-delete", {BGP + "comm-list-name": "E"}),
        ]
    )
    target = {"global-admin": 65001, "local-admin": 1}
    target = {"route-target": {"as2": [target]}}
    lists = {
        LISTS: {
            "extended-community-list": [
                {
                    "name": "E",
                    "type": "standard",
                    "entry": [dict({"sequence": 5, "action": "permit"}, **target)],
                }
            ]
        }
    }
    doc, _, _ = convert(lists, a_map(entries), bound())
    action = statement(doc)["entry"][0]["action"]
    assert action["extended-community"] == {"remove": {"all": [None]}}


def test_a_condition_that_only_counts_behind_a_default_route():
    "A map with a condition never sends the default route on its own."
    match = [("frr-route-map:ipv4-next-hop-prefix-list", {"list-name": "L4"})]
    use = bound(family="ipv6-unicast")
    use[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"] = {
        "ipv6-unicast": {"default-originate": {"enabled": True, "route-map": "M"}}
    }
    (why,) = refusals(guard_lists(), a_map(entry(match=match)), use)
    assert "never true at default-originate" in why


def test_an_export_that_takes_all_extended_communities():
    "Without a route target of its own the export stays off today."
    none = (BGP + "set-extcommunity-none", {BGP + "extcommunity-none": True})
    target = (BGP + "set-extcommunity-rt", {BGP + "extcommunity-rt": "1:1"})
    leak = {"ipv4-unicast": {"vpn-leaking": {"export-route-map": "M"}}}
    bgp = {"autonomous-system": AS, "address-family": leak}
    use = {VRF: [{"name": "default", "frr-bgp:bgp": bgp}]}
    (why,) = refusals(a_map(entry(sets=[none])), use)
    assert "an export without a route target stays off" in why
    doc, _, _ = convert(a_map(entry(sets=[none, target])), use)
    assert "add" in statement(doc)["entry"][0]["action"]["extended-community"]


def test_the_suppress_map_sees_the_prefix():
    match = [(RM + "ipv4-prefix-list", {"list-name": "L"})]
    lists = {FILTER: {"prefix-list": [prefixes(("permit", "10.0.0.0/8"))]}}
    doc, _, _ = convert(lists, a_map(entry(match=match)), asked_by_an_aggregate())
    assert statement(doc)["entry"][0]["from"] == {"prefix-list": "L"}


@pytest.mark.parametrize("place", ["suppress", "sid"])
def test_the_neighbor_where_this_router_asks(place):
    one = a_map(entry(match=peer_match("peer", peer_ipv4_address="192.0.2.9")))
    use = asked_by_an_aggregate()
    if place == "sid":
        family = {"ipv4-unicast": {"srv6-sid-export": {"route-map": "M"}}}
        use[VRF][0]["frr-bgp:bgp"]["address-family"] = family
    (why,) = refusals(one, use)
    assert "is asked as a route of this router today" in why


def test_a_link_local_next_hop_of_a_made_route():
    "The rule wants a route of a table."
    sets = [(RM + "ipv6-next-hop", {"ipv6-address": "fe80::1"})]
    six = {"network": [{"prefix": "2001:db8::/32", "route-map": "M"}]}
    use = originated()
    use[VRF][0]["frr-bgp:bgp"]["address-family"] = {"ipv6-unicast": six}
    doc, notes, _ = convert(a_map(entry(sets=sets)), use)
    assert "next-hop" not in statement(doc)["entry"][0]["action"]
    assert any("does nothing" in n and "ipv6-next-hop" in n for n in notes)
    neighbor = [{"address": "2001:db8::2", "remote-as": 65002}]
    neighbor[0]["address-family"] = {"ipv6-unicast": {"export-route-map": "M"}}
    use[VRF][0]["frr-bgp:bgp"]["neighbor"] = neighbor
    (why,) = refusals(a_map(entry(sets=sets)), use)
    assert "works at another" in why


def test_the_word_for_the_next_hop_by_the_binding():
    sets = [(BGP + "set-ipv4-nexthop", {BGP + "ipv4-nexthop": "peer-address"})]
    for leaf, word in (
        ("import-route-map", "peer-address"),
        ("export-route-map", "self"),
    ):
        doc, _, _ = convert(a_map(entry(sets=sets)), bound(leaf))
        assert statement(doc)["entry"][0]["action"]["next-hop"] == {word: [None]}


# clauses that ask for the family or the kind of the route before anything

# for each clause the answer of today beside that of its new word, for the
# routes of these families. same: alike. family: today never true, so the
# entry names the families it is for. drop: today it does nothing there.
# no: neither can be said, refused
GUARDED = "ipv4-unicast ipv4-labeled-unicast ipv4-vpn ipv6-unicast ipv6-vpn l2vpn-evpn"
IP4 = {"list-name": "L4"}
IP6 = {"list-name": "L6"}
ACL4 = {"list-name": "A4"}
ACL6 = {"list-name": "A6"}
RM = "frr-route-map:"
CONDITIONS = [
    (RM + "ipv4-address-list", ACL4, "same same same same same family"),
    (RM + "ipv6-address-list", ACL6, "same same same same same family"),
    (RM + "ipv4-prefix-list", IP4, "same same same same same same"),
    (RM + "ipv6-prefix-list", IP6, "same same same same same same"),
    (RM + "ipv4-next-hop-list", ACL4, "same same no family family family"),
    (RM + "ipv4-next-hop-prefix-list", IP4, "same same no family family family"),
    (RM + "ipv6-next-hop-list", ACL6, "family family family same no family"),
    (RM + "ipv6-next-hop-prefix-list", IP6, "family family family same no family"),
    (
        BGP + "ipv4-nexthop",
        {"ipv4-address": "192.0.2.1"},
        "same same no family family same",
    ),
    (
        BGP + "ipv6-nexthop",
        {"ipv6-address": "2001:db8::1"},
        "same same no same no same",
    ),
    (BGP + "ip-route-source", ACL4, "same same same family family family"),
    (BGP + "ip-route-source-prefix-list", IP4, "same same same family family family"),
    (
        BGP + "match-vpn-dataplane",
        {"vpn-dataplane": "mpls"},
        "family no same family same same",
    ),
    (BGP + "evpn-route-type", {"evpn-route-type": "macip"}, "no no no no no same"),
    (BGP + "evpn-l2vni", {"evpn-l2vni": 5}, "no no no no no same"),
    (BGP + "evpn-l3vni", {"evpn-l3vni": 5}, "no no no no no same"),
    (BGP + "evpn-rd", {"route-distinguisher": "1:1"}, "no no no no no same"),
    (BGP + "evpn-default-route", {"evpn-default-route": [None]}, "no no no no no same"),
    (BGP + "mac-address-list", {"list-name": "AM"}, "no no no no no same"),
]
ACTIONS = [
    (RM + "ipv4-next-hop", {"ipv4-address": "192.0.2.1"}, "same no no drop drop no"),
    (
        BGP + "set-ipv4-nexthop",
        {"ipv4-nexthop": "192.0.2.1"},
        "same no no drop drop no",
    ),
    (
        BGP + "set-ipv4-nexthop",
        {"ipv4-nexthop": "unchanged"},
        "same no no drop drop no",
    ),
    (
        BGP + "set-ipv4-nexthop",
        {"ipv4-nexthop": "peer-address"},
        "same no no drop drop no",
    ),
    (BGP + "ipv6-peer-address", {"preference": True}, "no no no same no no"),
    (
        BGP + "ipv6-nexthop-global",
        {"ipv6-address": "2001:db8::1"},
        "no no no same no no",
    ),
    (RM + "ipv6-next-hop", {"ipv6-address": "fe80::1"}, "no no no same no no"),
    (BGP + "set-evpn-l2vni", {"evpn-l2vni": 5}, "no no no no no same"),
    (
        BGP + "set-extcommunity-evpn-rmac",
        {"extcommunity-evpn-rmac": "02:00:00:00:00:01"},
        "no no no no no same",
    ),
]


def in_module(identity, value):
    module = identity.split(":")[0]
    if module == "frr-route-map":
        return value
    return {module + ":" + k: v for k, v in value.items()}


def guard_lists():
    lists = [
        prefixes(("permit", "192.0.2.0/24", None, 32), name="L4"),
        prefixes(("permit", "2001:db8::/32", None, 128), name="L6", family="ipv6"),
    ]
    plain = {"action": "permit", "ipv4-prefix": "192.0.2.0/24"}
    plain6 = {"action": "permit", "ipv6-prefix": "2001:db8::/32"}
    mac = {"action": "permit", "mac": "02:00:00:00:00:01"}
    return merged(
        {FILTER: {"prefix-list": lists}},
        access(plain, name="A4"),
        access(plain6, name="A6", kind="ipv6"),
        access(mac, name="AM", kind="mac"),
    )


def by_family(rows):
    for identity, value, answers in rows:
        for family, answer in zip(GUARDED.split(), answers.split()):
            yield identity, value, family, answer


def test_the_default_route_of_evpn():
    "An IP prefix route of length 0, of either family. It is no community."
    default = (BGP + "evpn-default-route", {BGP + "evpn-default-route": [None]})
    docs = (a_map(entry(match=[default])), bound(family="l2vpn-evpn"))
    doc, _, _ = convert(*docs)
    assert statement(doc)["entry"][0]["from"] == {
        "evpn": {"route-type": ["ip-prefix"]},
        "prefix-list": "default-routes",
    }
    assert doc[POLICY]["prefix-list"] == [
        {
            "name": "default-routes",
            "prefix": [
                {"ip-prefix": "0.0.0.0/0", "type": "exact"},
                {"ip-prefix": "::/0", "type": "exact"},
            ],
        }
    ]
    taken = prefixes(("permit", "10.0.0.0/8"), name="default-routes")
    (why,) = refusals(*docs, {FILTER: {"prefix-list": [taken]}})
    assert "rename it" in why


@pytest.mark.parametrize("identity, value, family, answer", list(by_family(CONDITIONS)))
def test_a_condition_that_asks_for_the_route_first(identity, value, family, answer):
    one = a_map(entry(match=[(identity, in_module(identity, value))]))
    docs = (guard_lists(), one, bound(family=family))
    if answer == "no":
        refusals(*docs)
        return
    asked = statement(convert(*docs)[0])["entry"][0]["from"]
    if answer == "same":
        assert "family" not in asked
    else:
        assert asked["family"] and family not in asked["family"]
        row = next(r for r in CONDITIONS if r[0] == identity)
        same = [f for f, a in zip(GUARDED.split(), row[2].split()) if a == "same"]
        assert set(same) <= set(asked["family"])


@pytest.mark.parametrize("identity, value, family, answer", list(by_family(ACTIONS)))
def test_an_action_that_asks_for_the_route_first(identity, value, family, answer):
    one = a_map(entry(sets=[(identity, in_module(identity, value))]))
    docs = (one, bound("export-route-map", family=family))
    if answer == "no":
        refusals(*docs)
        return
    doc, notes, _ = convert(*docs)
    action = statement(doc)["entry"][0]["action"]
    assert (action == ACCEPT) == (answer == "drop")
    assert any("does nothing for the routes of " + family in n for n in notes) == (
        answer == "drop"
    )


# an address list, a next hop and a source see nothing of a flowspec rule today,
# and would in a policy. An unreachable prefix has no next hop
OTHER_FAMILIES = (
    "ipv4-flowspec",
    "ipv6-flowspec",
    "ipv4-unreachability",
    "ipv6-unreachability",
)
OTHER_CONDITIONS = [
    (RM + "ipv4-address-list", ACL4, "no no same same"),
    (RM + "ipv6-address-list", ACL6, "no no same same"),
    (RM + "ipv4-prefix-list", IP4, "same same same same"),
    (RM + "ipv4-next-hop-list", ACL4, "no no no family"),
    (RM + "ipv6-next-hop-list", ACL6, "no no family no"),
    (RM + "ipv4-next-hop-prefix-list", IP4, "no no no family"),
    (RM + "ipv6-next-hop-prefix-list", IP6, "no no family no"),
    (BGP + "ipv4-nexthop", {"ipv4-address": "192.0.2.9"}, "no no no family"),
    (BGP + "ipv6-nexthop", {"ipv6-address": "2001:db8::9"}, "no no no no"),
    (BGP + "ip-route-source", ACL4, "no no same family"),
    (BGP + "ip-route-source-prefix-list", IP4, "no no same family"),
    (RM + "match-metric", {"metric": 7}, "same same same same"),
]


def bound_beside(family):
    "The map M at an IPv4 unicast neighbor and at one of family."
    use = bound(family="ipv4-unicast")
    leaf = "import-route-map"
    if "unreachability" in family:
        leaf = "allow-own-as-route-map"
    families = use[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"]
    families[family] = {leaf: "M"}
    return use


@pytest.mark.parametrize("identity, value, answers", OTHER_CONDITIONS)
@pytest.mark.parametrize("family", OTHER_FAMILIES)
def test_a_condition_in_flowspec_and_unreachability(identity, value, answers, family):
    one = a_map(entry(match=[(identity, in_module(identity, value))]))
    docs = (guard_lists(), one, bound_beside(family))
    answer = answers.split()[OTHER_FAMILIES.index(family)]
    if answer == "no":
        (why,) = refusals(*docs)
        never = "never true for a rule of import-policy %s today, and would be" % family
        assert (never in why) == ("flowspec" in family)
        return
    doc, _, _ = convert(*docs)
    asked = statement(doc)["entry"][0]["from"].get("family", [family])
    assert (family in asked) == (answer == "same")
    # a family is named where the map is bound in it
    assert not set(asked) & (set(OTHER_FAMILIES) - {family})
    peer = doc[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"][family]
    assert peer in ({"import-policy": ["M"]}, {"allow-own-as-policy": ["M"]})


def test_an_action_in_flowspec():
    use = bound(family="ipv4-flowspec")
    community = (BGP + "set-community", {BGP + "community-string": "1:1"})
    doc, _, _ = convert(a_map(entry(sets=[community])), use)
    assert statement(doc)["entry"][0]["action"]["community"]
    distance = (BGP + "distance", {BGP + "distance": 7})
    (why,) = refusals(a_map(entry(sets=[distance])), use)
    assert "action/distance is refused at import-policy ipv4-flowspec" in why


PREFER_GLOBAL = (BGP + "ipv6-prefer-global", {BGP + "preference": True})
OVER_IPV6 = {"address": "2001:db8::2"}


@pytest.mark.parametrize(
    "clause, peer, in_ipv4, in_ipv6",
    [
        (NEXT_HOP4, {}, {"ipv4-address": "192.0.2.9"}, None),
        (SELF, {}, {"peer-address": [None]}, None),
        (SELF, OVER_IPV6, None, None),
        (GLOBAL6, {}, {"ipv6-global": "2001:db8::9"}, {"ipv6-global": "2001:db8::9"}),
        (SELF6, OVER_IPV6, {"peer-address": [None]}, {"peer-address": [None]}),
        (SELF6, {}, None, None),
        (UNCHANGED, {}, "next-hop/unchanged is refused", None),
        (LOCAL6, {}, *["next-hop/ipv6-link-local is refused"] * 2),
        (PREFER_GLOBAL, {}, *["next-hop/ipv6-prefer-global is refused"] * 2),
    ],
)
def test_the_next_hop_of_a_flowspec_rule(clause, peer, in_ipv4, in_ipv6):
    "An import says where the rule redirects packets to. None: a note says it goes."
    one = a_map(entry(sets=[clause]))
    for family, new in (("ipv4-flowspec", in_ipv4), ("ipv6-flowspec", in_ipv6)):
        use = bound(family=family, **peer)
        if isinstance(new, str):
            (why,) = refusals(one, use)
            assert new in why
            continue
        doc, notes, _ = convert(one, use)
        action = statement(doc)["entry"][0]["action"]
        assert action.get("next-hop") == new
        assert any("does nothing" in n for n in notes) == (new is None)


def test_the_next_hop_of_a_flowspec_rule_beside_others():
    "At an export, and where an IPv6 route has a next hop that stays."
    for clause in (NEXT_HOP4, GLOBAL6):
        for family in ("ipv4-flowspec", "ipv6-flowspec"):
            refusals(
                a_map(entry(sets=[clause])), bound("export-route-map", family=family)
            )
    use = bound(family="ipv6-flowspec")
    families = use[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"]
    families["ipv6-unicast"] = {"import-route-map": "M"}
    (why,) = refusals(a_map(entry(sets=[GLOBAL6])), use)
    assert "the link-local next hop of the neighbor stays beside it today" in why


def test_a_neighbor_with_the_routes_of_another_family():
    match = [(BGP + "ip-route-source-prefix-list", {BGP + "list-name": "L4"})]
    one = a_map(entry(match=match))
    use = bound(family="ipv6-unicast")
    families = use[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"]
    families["ipv4-unicast"] = {"import-route-map": "M"}
    doc, _, _ = convert(guard_lists(), one, use)
    assert statement(doc)["entry"][0]["from"] == {
        "family": [
            "ipv4-unicast",
            "ipv4-multicast",
            "ipv4-labeled-unicast",
            "ipv4-vpn",
        ],
        "received-from": {"prefix-list": "L4"},
    }


@pytest.mark.parametrize("family", ["ipv4-labeled-unicast", "ipv6-labeled-unicast"])
def test_the_default_route_of_labeled_unicast(family):
    use = bound(family=family)
    held_ = use[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"]
    held_[family] = {"default-originate": {"route-map": "M"}}
    sets = [(BGP + "set-community", {BGP + "community-string": "1:1"})]
    doc, _, _ = convert(a_map(entry(sets=sets)), use)
    action = statement(doc)["entry"][0]["action"]
    assert action["community"] == {"set": {"community": [pair("1:1")]}}


def test_an_action_that_works_at_one_of_two_bindings():
    sets = [(RM + "ipv4-next-hop", {"ipv4-address": "192.0.2.1"})]
    use = bound("export-route-map", family="ipv6-unicast")
    families = use[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"]
    families["ipv4-unicast"] = {"export-route-map": "M"}
    (why,) = refusals(a_map(entry(sets=sets)), use)
    assert "does nothing at export-policy ipv6-unicast, and works at another" in why
    # the entry is for IPv4 routes alone
    match = [(BGP + "ipv4-nexthop", {BGP + "ipv4-address": "192.0.2.9"})]
    doc, _, _ = convert(a_map(entry(match=match, sets=sets)), use)
    new = statement(doc)["entry"][0]
    assert "ipv6-unicast" not in new["from"]["family"]
    assert new["action"]["next-hop"] == {"ipv4-address": "192.0.2.1"}


def with_families(leaf, *families):
    "A neighbor that binds the map M in each of families."
    use = bound(leaf, family=families[0])
    held_ = use[VRF][0]["frr-bgp:bgp"]["neighbor"][0]["address-family"]
    for family in families[1:]:
        held_[family] = {leaf: "M"}
    return use


def test_an_entry_is_checked_where_it_is_asked():
    match = [(BGP + "ipv4-nexthop", {BGP + "ipv4-address": "192.0.2.9"})]
    sets = [(BGP + "label-index", {BGP + "label-index": 7})]
    use = with_families("export-route-map", "ipv4-labeled-unicast", "ipv6-unicast")
    doc, _, _ = convert(a_map(entry(match=match, sets=sets)), use)
    assert "ipv6-unicast" not in statement(doc)["entry"][0]["from"]["family"]
    refusals(a_map(entry(sets=sets)), use)


def test_two_conditions_with_families_of_their_own():
    source = (BGP + "ip-route-source", {BGP + "list-name": "A4"})
    address = (RM + "ipv6-address-list", ACL6)
    use = bound(family="l2vpn-evpn")
    for match in ([source, address], [address, source]):
        doc, _, _ = convert(guard_lists(), a_map(entry(match=match)), use)
        families = statement(doc)["entry"][0]["from"]["family"]
        assert {f[:4] for f in families} == {"ipv4"}


def test_a_blackhole_of_the_other_family():
    kind = {"ipv4-next-hop-type": "blackhole"}
    one = a_map(entry(match=[(RM + "ipv4-next-hop-type", kind)]))
    use = originated()
    family = {"redistribute": [{"protocol": "static", "route-map": "M"}]}
    use[VRF][0]["frr-bgp:bgp"]["address-family"] = {"ipv6-unicast": family}
    doc, _, _ = convert(one, use)
    assert "ipv6-unicast" not in statement(doc)["entry"][0]["from"]["family"]


def test_a_next_hop_told_in_the_vpn():
    value = {BGP + "ipv4-address": "192.0.2.1"}
    one = a_map(entry(sets=[(BGP + "ipv4-vpn-address", value)]))
    use = originated()
    bgp = use[VRF][0]["frr-bgp:bgp"]
    leak = {"vpn-leaking": {"export-route-map": "M"}}
    bgp["address-family"] = {"ipv4-unicast": leak}
    doc, _, _ = convert(one, use)
    action = statement(doc)["entry"][0]["action"]
    assert action["vpn-export-next-hop"] == "192.0.2.1"
    bgp["address-family"] = {"ipv6-unicast": leak}
    (why,) = refusals(one, use)
    assert "in another way today" in why


def test_an_ipv4_address_in_the_form_of_ipv6():
    lists = {FILTER: {"prefix-list": [prefixes(("permit", "any"), family="ipv6")]}}
    match = [(RM + "ipv6-next-hop-prefix-list", {"list-name": "L"})]
    use = bound(family="ipv6-unicast")
    (why,) = refusals(lists, a_map(entry(match=match)), use)
    assert "mapped IPv4 addresses" in why
    mapped = {BGP + "ipv6-address": "::ffff:192.0.2.1"}
    refusals(a_map(entry(match=[(BGP + "ipv6-nexthop", mapped)])), use)


def test_the_global_one_of_two_next_hops():
    sets = [(BGP + "ipv6-prefer-global", {BGP + "preference": True})]
    one = a_map(entry(sets=sets))
    doc, _, _ = convert(one, bound(family="ipv6-unicast"))
    action = statement(doc)["entry"][0]["action"]
    assert action["next-hop"] == {"ipv6-prefer-global": [None]}
    use = originated()
    bgp = use[VRF][0]["frr-bgp:bgp"]
    bgp["address-family"] = {"ipv6-unicast": {"rib-route-map": "M"}}
    (why,) = refusals(one, use)
    assert "works on received routes alone today" in why


def test_two_conditions_that_no_route_has():
    match = [
        (RM + "ipv4-next-hop-prefix-list", IP4),
        (RM + "ipv6-next-hop-list", ACL6),
    ]
    refusals(guard_lists(), a_map(entry(match=match)), bound(family="l2vpn-evpn"))


ZEBRA = "frr-zebra-route-map:"
GATEWAY4 = (
    BGP + "set-evpn-gateway-ip-ipv4",
    {BGP + "evpn-gateway-ip-ipv4": "192.0.2.1"},
)
GATEWAY6 = (
    BGP + "set-evpn-gateway-ip-ipv6",
    {BGP + "evpn-gateway-ip-ipv6": "2001:db8::1"},
)
L2VNI = (BGP + "set-evpn-l2vni", {BGP + "evpn-l2vni": 10})
LABEL5 = (BGP + "set-evpn-rt5-mpls-label", {BGP + "evpn-rt5-mpls-label": 300})
MED7 = ("frr-route-map:set-metric", {"value": 7})
TYPE_MAC_IP = (BGP + "evpn-route-type", {BGP + "evpn-route-type": "macip"})
PREFIXES4 = (RM + "ipv4-prefix-list", {"list-name": "L4"})
PREFIXES6 = (RM + "ipv6-prefix-list", {"list-name": "L6"})
WITH_L3VNI = ["mac-ip", "ip-prefix"]


@pytest.mark.parametrize(
    "match, sets, text",
    [
        (
            [
                (ZEBRA + "ipv4-prefix-length", {ZEBRA + "ipv4-prefix-length": 24}),
                (ZEBRA + "ipv6-prefix-length", {ZEBRA + "ipv6-prefix-length": 48}),
            ],
            [],
            "two conditions on the prefix length",
        ),
        (
            [],
            [LOCAL6, (BGP + "ipv6-prefer-global", {BGP + "preference": True})],
            "a link-local next hop beside prefer-global",
        ),
        (
            [],
            [
                NEXT_HOP4,
                (BGP + "ipv4-vpn-address", {BGP + "ipv4-address": "192.0.2.9"}),
            ],
            "the next hop of an export into the VPN beside the next hop",
        ),
        (
            [(ZEBRA + "ipv6-prefix-length", {ZEBRA + "ipv6-prefix-length": 48})],
            [GATEWAY4],
            "a gateway IP of the other family than the prefix",
        ),
    ],
)
def test_what_no_policy_can_hold(match, sets, text):
    "The schema refuses the two together, and a map that is bound nowhere has them."
    (why,) = refusals(a_map(entry(match=match, sets=sets)))
    assert text in why
    for one in match:
        convert(a_map(entry(match=[one])))
    for one in sets:
        convert(a_map(entry(sets=[one])))


def in_evpn(*entries):
    lists = guard_lists()
    use = bound("export-route-map", family="l2vpn-evpn")
    return lists, a_map(*entries), use


@pytest.mark.parametrize(
    "field, new, asks",
    [
        (L3VNI, {"l3vni": 5010}, {"route-type": WITH_L3VNI}),
        (L2VNI, {"l2vni": 10}, {"route-type": ["mac-ip"]}),
        (LABEL5, {"rt5-mpls-label": 300}, {"route-type": ["ip-prefix"]}),
        (
            GATEWAY4,
            {"gateway-ip": "192.0.2.1"},
            {"route-type": ["ip-prefix"], "ip-family": "ipv4"},
        ),
        (
            GATEWAY6,
            {"gateway-ip": "2001:db8::1"},
            {"route-type": ["ip-prefix"], "ip-family": "ipv6"},
        ),
    ],
)
def test_a_field_that_only_some_evpn_routes_have(field, new, asks):
    """The check at the commit wants the type of the route beside the field.
    The routes of the others pass an entry of their own."""
    doc, _, _ = convert(*in_evpn(entry(sets=[MED7, field])))
    med = {"metric": {"set": 7}}
    assert statement(doc)["entry"] == [
        {
            "name": "10-evpn",
            "from": {"evpn": asks},
            "action": dict(ACCEPT, evpn=new, **med),
        },
        {"name": "10", "action": dict(ACCEPT, **med)},
    ]
    assert "default-action" not in statement(doc)


def test_the_type_that_the_conditions_say():
    doc, _, _ = convert(*in_evpn(entry(match=[TYPE_PREFIX], sets=[L3VNI])))
    (one,) = statement(doc)["entry"]
    assert one["from"] == {"evpn": {"route-type": ["ip-prefix"]}}
    # an entry that goes on is one entry too
    first = entry(match=[TYPE_PREFIX], sets=[L3VNI], **{"exit-policy": "next"})
    doc, _, _ = convert(*in_evpn(first, entry(20)))
    assert [e["name"] for e in statement(doc)["entry"]] == ["10", "20"]
    # and the condition of a list says it by the family of its prefixes
    doc, _, _ = convert(
        *in_evpn(entry(match=[PREFIXES4, TYPE_PREFIX], sets=[GATEWAY4]))
    )
    (one,) = statement(doc)["entry"]
    asks = {"route-type": ["ip-prefix"], "ip-family": "ipv4"}
    assert one["from"] == {"prefix-list": "L4", "evpn": asks}
    # the gateway of the other family is not set today
    other = entry(match=[PREFIXES6, TYPE_PREFIX], sets=[GATEWAY4])
    (why,) = refusals(*in_evpn(other))
    assert "a gateway IP of the other family than the prefix" in why


RMAC = (
    BGP + "set-extcommunity-evpn-rmac",
    {BGP + "extcommunity-evpn-rmac": "02:00:00:00:00:01"},
)
LABEL1 = (BGP + "set-evpn-rt2-mpls-label1", {BGP + "evpn-rt2-mpls-label1": 300})
LABEL2 = (BGP + "set-evpn-rt2-mpls-label2", {BGP + "evpn-rt2-mpls-label2": 301})
ONLY_MAC_IP = [("mac-ip", None)]
IPV4_PREFIX, IPV6_PREFIX = ("ip-prefix", "ipv4"), ("ip-prefix", "ipv6")
EVPN_ROUTES = ONLY_MAC_IP + [
    IPV4_PREFIX,
    IPV6_PREFIX,
    ("inclusive-multicast", None),
    ("ethernet-ad", None),
    ("ethernet-segment", None),
]
# the clause, the new leaf with its value, and the routes that it changes today
EVPN_FIELDS = [
    (GATEWAY4, ("gateway-ip", "192.0.2.1"), [IPV4_PREFIX]),
    (GATEWAY6, ("gateway-ip", "2001:db8::1"), [IPV6_PREFIX]),
    (RMAC, ("router-mac", "02:00:00:00:00:01"), EVPN_ROUTES[:3]),
    (L2VNI, ("l2vni", 10), ONLY_MAC_IP),
    (L3VNI, ("l3vni", 5010), EVPN_ROUTES[:3]),
    (LABEL1, ("rt2-mpls-label1", 300), ONLY_MAC_IP),
    (LABEL2, ("rt2-mpls-label2", 301), ONLY_MAC_IP),
    (LABEL5, ("rt5-mpls-label", 300), EVPN_ROUTES[1:3]),
]
# two that write one field of one route, or that take each other off
ONE_FIELD = [
    {"gateway-ip", "router-mac"},
    {"l2vni", "rt2-mpls-label1"},
    {"l3vni", "rt2-mpls-label2"},
    {"l3vni", "rt5-mpls-label"},
]
# the conditions of an entry, and the routes that they are true for
EVPN_ASKED = [
    ([], EVPN_ROUTES),
    ([TYPE_PREFIX], [IPV4_PREFIX, IPV6_PREFIX]),
    ([TYPE_MAC_IP], ONLY_MAC_IP),
    ([PREFIXES4, TYPE_PREFIX], [IPV4_PREFIX]),
    ([PREFIXES6, TYPE_PREFIX], [IPV6_PREFIX]),
    ([(BGP + "evpn-l3vni", {BGP + "evpn-l3vni": 5010})], EVPN_ROUTES[:3]),
]


def walked(entries, family, route):
    """The changes that the route, a pair of its type and its IP version, takes
    on its way: a list that holds the EVPN fields of each entry it matches."""
    kind, version = route
    found = []
    for one in entries:
        cond = one.get("from", {})
        evpn = cond.get("evpn", {})
        if family not in cond.get("family", [family]):
            continue
        if kind not in evpn.get("route-type", [kind]):
            continue
        if evpn.get("ip-family", version) != version:
            continue
        found.append(one["action"].get("evpn", {}))
        if one["action"]["type"] != "next-entry":
            break
    return found


@pytest.mark.parametrize("goes_on", [False, True])
@pytest.mark.parametrize("match, routes", EVPN_ASKED)
@pytest.mark.parametrize("count", [2, 3])
def test_fields_of_evpn_routes_together(count, match, routes, goes_on):
    """Each route gets the fields that it has, as today, by one entry alone. What
    is refused has two changes of one field, or one that no route has."""
    taken = 0
    more = {"exit-policy": "next"} if goes_on else {}
    for some in itertools.combinations(EVPN_FIELDS, count):
        names = [leaf[0] for _, leaf, _ in some]
        maps = [entry(match=match, sets=[clause for clause, _, _ in some], **more)]
        maps += [entry(20)] * goes_on
        lost = any(not set(routes) & set(have) for _, _, have in some)
        if (
            lost
            or len(set(names)) < count
            or any(pair_ <= set(names) for pair_ in ONE_FIELD)
        ):
            assert refusals(*in_evpn(*maps)), names
            continue
        taken += 1
        doc, _, _ = convert(*in_evpn(*maps))
        entries = statement(doc)["entry"]
        assert len({e["name"] for e in entries}) == len(entries)
        for route in routes:
            want = {leaf[0]: leaf[1] for _, leaf, have in some if route in have}
            first = [want] + [{}] * goes_on
            assert walked(entries, "l2vpn-evpn", route) == first, (names, route)
    assert taken or count == 3


def test_the_entries_of_the_routes_with_the_same_fields():
    "The router MAC goes into both types of routes, the label into one."
    doc, _, _ = convert(*in_evpn(entry(sets=[MED7, RMAC, LABEL1])))
    med = {"metric": {"set": 7}}
    mac = {"router-mac": "02:00:00:00:00:01"}
    assert statement(doc)["entry"] == [
        {
            "name": "10-mac-ip",
            "from": {"evpn": {"route-type": ["mac-ip"]}},
            "action": dict(ACCEPT, evpn=dict(mac, **{"rt2-mpls-label1": 300}), **med),
        },
        {
            "name": "10-ip-prefix",
            "from": {"evpn": {"route-type": ["ip-prefix"]}},
            "action": dict(ACCEPT, evpn=mac, **med),
        },
        {"name": "10", "action": dict(ACCEPT, **med)},
    ]
    # an entry that goes on takes a route once: each says its routes
    goes_on = entry(sets=[MED7, GATEWAY4, L2VNI], **{"exit-policy": "next"})
    doc, _, _ = convert(*in_evpn(goes_on, entry(20)))
    assert [
        (e["name"], e.get("from", {}).get("evpn")) for e in statement(doc)["entry"]
    ] == [
        ("10-ip-prefix-ipv4", {"route-type": ["ip-prefix"], "ip-family": "ipv4"}),
        ("10-mac-ip", {"route-type": ["mac-ip"]}),
        (
            "10",
            {
                "route-type": [
                    "inclusive-multicast",
                    "ethernet-ad",
                    "ethernet-segment",
                ]
            },
        ),
        ("10-ip-prefix-ipv6", {"route-type": ["ip-prefix"], "ip-family": "ipv6"}),
        ("20", None),
    ]


@pytest.mark.parametrize(
    "use, says",
    [
        ({}, "Policies and lists are the tree below."),
        (
            {VRF: [{"name": "default", "frr-zebra:zebra": {"router-id": "192.0.2.1"}}]},
            "Policies and lists are the tree below.",
        ),
        (bound(), "BGP is the tree below (bgpd --model)."),
    ],
    ids=["policies alone", "beside zebra", "beside BGP"],
)
def test_what_the_comment_in_front_of_the_section_says(use, says):
    "The comment of the old file goes, and a second pass finds the new one."
    text = "hostname r1\n%s%s\n%s\n" % (
        conffile.POLICY_NOTE,
        conffile.DIVIDER,
        json.dumps(merged(a_map(entry()), use)),
    )
    new, _ = topolicy.convert_text(text)
    comments = [line for line in new.splitlines() if "tree below" in line]
    assert comments == ["! " + says]
    head, doc = conffile.split_section(new)
    assert "tree below" not in head
    assert conffile.with_section(head, doc) == new


def test_a_policy_that_a_commit_would_refuse(monkeypatch):
    "The last step asks for each policy where it is bound, whatever made it."
    data = a_map(entry(sets=[LABEL5]))
    convert(*in_evpn(entry(sets=[LABEL5])))
    monkeypatch.setattr(topolicy.Map, "_by_routes", lambda _, entry, new, types: [new])
    use = bound("export-route-map", family="l2vpn-evpn")
    text, result = topolicy.convert_text(section(merged(data, use)))
    ((line, why),) = result.refusals
    assert text is None
    assert "export-route-map" in section(merged(data, use)).splitlines()[line - 1]
    assert why == (
        'bound at export-policy l2vpn-evpn: policy "M", entry "10": '
        "The entry changes a field of ip-prefix routes."
    )


SRC = (ZEBRA + "src-address", {ZEBRA + "ipv4-src-address": "192.0.2.1"})


def in_zebra(**filters):
    "The filters of zebra that name the map M, by their containers."
    entry_ = {"name": "default", "frr-router:router": {}}
    if "install" in filters:
        entry_["frr-router:router"]["install-filter"] = {"ipv4": {"all-protocols": "M"}}
    if "tracking" in filters:
        found = {"ipv4-filter": {"all-protocols": "M"}}
        entry_["frr-router:router"]["next-hop-tracking"] = found
    return {VRF: [entry_]}


def kernel_import():
    one = {"afi-safi": "ipv4-unicast", "table-id": 7, "route-map": "M"}
    return {"frr-router:router": {"rib": {"kernel-table-import": [one]}}}


OSPF_DEFAULT = "router ospf\n default-information originate route-map M\nexit\n"
PIM_RM = "frr-pim-route-map:"
JOIN_FILTER = "router pim\n join-filter route-map M\nexit\n"


@pytest.mark.parametrize(
    "use, head, action, place",
    [
        (in_zebra(tracking=1), "", SRC, "next-hop-filter ipv4-unicast"),
        (kernel_import(), "", SRC, "kernel-table-import ipv4-unicast"),
        (bound("allow-own-as-route-map"), "", MED7, "allow-own-as-policy ipv4-unicast"),
        ({}, OSPF_DEFAULT, MED7, "ospf-default-originate ipv4-unicast"),
    ],
    ids=["next hops", "kernel tables", "own AS", "ospfd"],
)
def test_an_action_where_a_policy_only_decides(use, head, action, place):
    "It does nothing there, and a commit refuses it: the entry stays without it."
    one = a_map(entry(match=[PREFIXES4], sets=[action]))
    doc, notes, _ = convert(guard_lists(), one, use, head=head)
    (made,) = statement(doc)["entry"]
    assert made == {"name": "10", "from": {"prefix-list": "L4"}, "action": ACCEPT}
    name = action[0].split(":")[1]
    want = "route-map M entry 10: %s does nothing at %s: left out" % (name, place)
    assert [n for n in notes if "left out" in n] == [want]


def both_places(kind):
    if kind == "bgpd":
        use = bound()
        (peer,) = use[VRF][0]["frr-bgp:bgp"]["neighbor"]
        peer["address-family"]["ipv4-unicast"]["allow-own-as-route-map"] = "M"
        return use, "", MED7
    if kind == "zebra":
        return in_zebra(install=1, tracking=1), "", SRC
    line = " redistribute static route-map M\n default-information"
    return {}, OSPF_DEFAULT.replace(" default-information", line), MED7


@pytest.mark.parametrize(
    "use, head",
    [
        (in_zebra(tracking=1), ""),
        (kernel_import(), ""),
        ({}, OSPF_DEFAULT),
        ({}, JOIN_FILTER),
    ],
    ids=["next hops", "kernel tables", "ospfd", "pimd"],
)
def test_an_action_that_the_deciding_daemon_does_not_have(use, head):
    "Its map takes no route today, it is not a map without the action."
    (why,) = refusals(a_map(entry(sets=[NEXT_HOP4])), use, head=head)
    assert "ipv4-next-hop is no clause of" in why


@pytest.mark.parametrize("kind", ["bgpd", "zebra", "ospfd"])
def test_a_map_where_it_changes_routes_and_where_it_only_decides(kind):
    "Two policies, and each place names its own."
    use, head, action = both_places(kind)
    doc, notes, new_head = convert(a_map(entry(sets=[action])), use, head=head)
    assert set(statement(doc)["entry"][0]["action"]) > {"type"}
    assert statement(doc, "M-decides")["entry"] == [{"name": "10", "action": ACCEPT}]
    assert len([n for n in notes if "left out" in n]) == 1
    text = new_head + json.dumps(doc.get(VRF, []))
    names = re.findall(r'(\S+)": \["(M[\w-]*)"\]|(\S+) \S+ route-map (M[\w-]*)', text)
    assert sorted(a or b for _, a, _, b in names) == ["M", "M-decides"]
    if kind == "ospfd":
        assert " redistribute static route-map M\n" in new_head
        assert "originate route-map M-decides\n" in new_head
    if kind == "bgpd":
        assert '"allow-own-as-policy": ["M-decides"]' in text


def test_a_group_of_the_other_family():
    "pimd refuses the policy, where the condition was never true."
    group = "ipv4-multicast-group"
    match = [(PIM_RM + group, {PIM_RM + group + "-address": "239.1.1.1"})]
    (why,) = refusals(
        a_map(entry(match=match)), head=JOIN_FILTER.replace("pim", "pim6")
    )
    assert why.startswith('bound at multicast-filter ipv6-multicast: policy "M"')


def test_a_verdict_that_reads_what_an_action_wrote():
    "Without the action the next entry has another answer."
    asks = ("frr-route-map:match-metric", {"metric": 7})
    maps = [entry(sets=[MED7], **{"exit-policy": "next"}), entry(20, match=[asks])]
    (why,) = refusals(a_map(*maps), bound("allow-own-as-route-map"))
    assert "entry 20 can ask for what set-metric wrote" in why
    # an answer by the prefix does not
    maps[1] = entry(20, match=[PREFIXES4])
    convert(guard_lists(), a_map(*maps), bound("allow-own-as-route-map"))


@pytest.mark.parametrize("goes_on", [False, True])
def test_the_gateway_at_a_neighbor_and_at_a_tenant(goes_on):
    """The routes of a tenant have no type yet when the map is asked, those of a
    neighbor have to say it: one entry for each."""
    use = tenant()
    evpn = bound("export-route-map", family="l2vpn-evpn")
    use[VRF][0]["frr-bgp:bgp"] = evpn[VRF][0]["frr-bgp:bgp"]
    more = {"exit-policy": "next"} if goes_on else {}
    maps = [entry(sets=[MED7, GATEWAY4], **more)] + [entry(20)] * goes_on
    doc, _, _ = convert(a_map(*maps), use)
    entries = statement(doc)["entry"]
    gateway = {"gateway-ip": "192.0.2.1"}
    rest = [{}] * goes_on
    for route in EVPN_ROUTES:
        want = gateway if route == IPV4_PREFIX else {}
        assert walked(entries, "l2vpn-evpn", route) == [want] + rest, route
    assert walked(entries, "ipv4-unicast", (None, None)) == [gateway] + rest
    asked = {"family": ["ipv4-unicast"]}
    assert {"name": "10-ipv4-unicast", "from": asked}.items() <= entries[1].items()
    assert all("evpn" not in e["from"] for e in entries if e.get("from") == asked)


def test_the_address_of_the_session():
    sets = [(BGP + "set-ipv4-nexthop", {BGP + "ipv4-nexthop": "peer-address"})]
    one = a_map(entry(sets=sets))
    doc, notes, _ = convert(one, bound(address="2001:db8::2"))
    assert statement(doc)["entry"][0]["action"] == ACCEPT
    assert any("does nothing over an IPv6 session" in n for n in notes)
    six = a_map(entry(sets=[(BGP + "ipv6-peer-address", {BGP + "preference": True})]))
    doc, notes, _ = convert(six, bound(family="ipv6-unicast"))
    assert statement(doc)["entry"][0]["action"] == ACCEPT
    assert any("does nothing over an IPv4 session" in n for n in notes)
    (why,) = refusals(six, bound(family="ipv6-unicast", address="2001:db8::2"))
    assert "stays beside it today" in why
    use = bound()
    bgp = use[VRF][0]["frr-bgp:bgp"]
    (peer,) = bgp.pop("neighbor")
    peer["interface"] = "eth0"
    del peer["address"]
    bgp["interface-neighbor"] = [peer]
    (why,) = refusals(one, use)
    assert "the family of the session is not known" in why


def test_the_l2vni_of_other_types_of_routes():
    vni = (BGP + "evpn-l2vni", {BGP + "evpn-l2vni": 5})
    use = bound(family="l2vpn-evpn")
    doc, _, _ = convert(a_map(entry(match=[vni])), use)
    evpn = {"l2vni": 5, "route-type": ["mac-ip"]}
    assert statement(doc)["entry"][0]["from"] == {"evpn": evpn}
    kind = (BGP + "evpn-route-type", {BGP + "evpn-route-type": "multicast"})
    (why,) = refusals(a_map(entry(match=[vni, kind])), use)
    assert "the L2 VNI of a route of another type than mac-ip" in why


def test_the_neighbor_of_a_leaked_route():
    source = peer_match("src-peer", src_peer_ipv4_address="192.0.2.9")
    one = a_map(entry(match=source))
    use = bound("export-route-map")
    convert(one, use)
    leak = {"ipv4-unicast": {"vpn-leaking": {"import-from-vrf": ["blue"]}}}
    use[VRF][0]["frr-bgp:bgp"]["address-family"] = leak
    text, result = topolicy.convert_text(section(merged(one, use)))
    assert text is None
    assert "a leaked route has another neighbor there today" in result.refusals[0][1]


@pytest.mark.parametrize(
    "identity, value, answers",
    [
        (RM + "ipv4-address-list", ACL4, "same same"),
        (RM + "ipv4-prefix-list", IP4, "same same"),
        (RM + "ipv4-next-hop-list", ACL4, "same no"),
        (RM + "ipv4-next-hop-prefix-list", IP4, "same no"),
        (RM + "ipv4-next-hop-type", {"ipv4-next-hop-type": "blackhole"}, "same family"),
        (RM + "ipv6-next-hop-type", {"ipv6-next-hop-type": "blackhole"}, "family same"),
    ],
)
def test_the_conditions_of_zebra(identity, value, answers):
    one = a_map(entry(match=[(identity, value)]))
    for family, answer in zip(("ipv4", "ipv6"), answers.split()):
        rule = {"install-filter": {family: {"all-protocols": "M"}}}
        use = {VRF: [{"name": "default", "frr-router:router": rule}]}
        if answer == "no":
            refusals(guard_lists(), one, use)
            continue
        asked = statement(convert(guard_lists(), one, use)[0])["entry"][0]["from"]
        assert ("family" in asked) == (answer == "family")


def test_the_source_address_of_the_other_family():
    module = "frr-zebra-route-map:"
    sets = [(module + "src-address", {module + "ipv4-src-address": "192.0.2.1"})]
    rule = {"install-filter": {"ipv6": {"all-protocols": "M"}}}
    use = {VRF: [{"name": "default", "frr-router:router": rule}]}
    (why,) = refusals(a_map(entry(sets=sets)), use)
    assert "a source address of the other family" in why


# bindings


def test_the_bindings_become_chains():
    use = bound("import-route-map")
    bgp = use[VRF][0]["frr-bgp:bgp"]
    bgp["address-family"] = {
        "ipv4-unicast": {
            "rib-route-map": "M",
            "network": [{"prefix": "10.0.0.0/8", "route-map": "M"}],
            "aggregate": [{"prefix": "10.0.0.0/8", "suppress-route-map": "M"}],
            "redistribute": [{"protocol": "static", "route-map": "M"}],
            "vpn-leaking": {"import-route-map": "M", "export-route-map": "M"},
        }
    }
    bgp["default-originate"] = {"set-only-route-map": "unconditional"}
    rule = {"name": "bgp", "route-map": "M"}
    use[VRF][0]["frr-router:router"] = {
        "install-filter": {"ipv4": {"all-protocols": "M", "protocol": [rule]}}
    }
    doc, _, _ = convert(a_map(entry()), use)
    new = doc[VRF][0]["frr-bgp:bgp"]
    assert new["neighbor"][0]["address-family"]["ipv4-unicast"] == {
        "import-policy": ["M"]
    }
    family = new["address-family"]["ipv4-unicast"]
    assert family["rib-policy"] == ["M"]
    assert family["network"][0]["policy"] == ["M"]
    assert family["aggregate"][0]["suppress-policy"] == ["M"]
    assert family["redistribute"][0]["policy"] == ["M"]
    assert family["vpn-leaking"] == {"import-policy": ["M"], "export-policy": ["M"]}
    assert new["default-originate"] == {"set-only-policy": "unconditional"}
    assert doc[VRF][0]["frr-router:router"]["install-filter"]["ipv4"] == {
        "all-protocols": ["M"],
        "protocol": [{"name": "bgp", "policy": ["M"]}],
    }


def test_a_default_that_changes_is_written():
    doc, notes, _ = convert(a_map(entry()), bound("export-route-map"))
    reflection = doc[VRF][0]["frr-bgp:bgp"]["route-reflection"]
    assert reflection == {"apply-outbound-set-actions": False}
    assert any("apply-outbound-set-actions false" in n for n in notes)
    use = bound("export-route-map")
    kept = {"apply-outbound-set-actions": True, "cluster-id": "192.0.2.1"}
    use[VRF][0]["frr-bgp:bgp"]["route-reflection"] = kept
    doc, _, _ = convert(a_map(entry()), use)
    assert doc[VRF][0]["frr-bgp:bgp"]["route-reflection"] == kept
    doc, _, _ = convert(a_map(entry()), bound())
    assert "route-reflection" not in doc[VRF][0]["frr-bgp:bgp"]


def test_a_default_stays_unset_where_the_policies_are_new():
    "Unset is true in such a file, and it was true before."
    doc = {
        VRF: [
            {
                "name": "default",
                "frr-bgp:bgp": {
                    "autonomous-system": AS,
                    "neighbor": [
                        {
                            "address": "192.0.2.2",
                            "remote-as": 65001,
                            "address-family": {
                                "ipv4-unicast": {"export-policy": ["M"]}
                            },
                        }
                    ],
                },
            }
        ],
        POLICY: {
            "policy-statement": [{"name": "M", "default-action": {"type": "accept"}}]
        },
    }
    text = section(doc)
    new, result = topolicy.convert_text(text)
    assert new == text and not result.notes and not result.refusals


def with_policies():
    "The stored files of the topotests whose policies are in /policy already."
    top = os.path.join(SRCDIR, "tests", "topotests")
    for where, _, names in sorted(os.walk(top)):
        for name in sorted(names):
            path = os.path.join(where, name)
            if not name.endswith(".conf"):
                continue
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            if '"frr-policy:policy"' in text and "frr-route-map:lib" not in text:
                yield os.path.relpath(path, top), text


def test_the_files_with_policies_stay():
    found = dict(with_policies())
    if not found:
        pytest.skip("the files of the topotests are not there")
    changed = [
        path for path, text in found.items() if topolicy.convert_text(text)[0] != text
    ]
    assert len(found) > 10 and changed == []


def test_what_a_place_does_not_apply():
    sets = [("frr-route-map:set-tag", {"tag": 5})]
    (why,) = refusals(a_map(entry(sets=sets)), bound("export-route-map"))
    assert "action/tag is refused at export-policy ipv4-unicast" in why
    source = [
        (
            "frr-zebra-route-map:src-address",
            {"frr-zebra-route-map:ipv4-src-address": "192.0.2.1"},
        )
    ]
    (why,) = refusals(a_map(entry(sets=source)), bound())
    assert "src-address is no clause of import-policy" in why


def test_the_import_of_a_kernel_table():
    table = {"afi-safi": "ipv4-multicast", "table-id": 10, "route-map": "M"}
    use = {"frr-router:router": {"rib": {"kernel-table-import": [table]}}}
    doc, _, _ = convert(a_map(entry()), use)
    (new,) = doc["frr-router:router"]["rib"]["kernel-table-import"]
    assert new["policy"] == ["M"]
    nowhere = bound("unsuppress-route-map", family="ipv4-flowspec")
    (why,) = refusals(a_map(entry()), nowhere)
    assert "no policy can be bound at unsuppress-policy ipv4-flowspec" in why


def test_the_local_preference_for_an_external_neighbor():
    sets = [(BGP + "set-local-preference", {BGP + "local-pref": "200"})]
    one = a_map(entry(sets=sets))
    doc, notes, _ = convert(one, bound("export-route-map"))
    assert statement(doc)["entry"] == [{"name": "10", "action": ACCEPT}]
    assert any("is not sent to an external neighbor" in n for n in notes)
    for use in (
        bound("export-route-map", **{"remote-as": AS}),
        bound("import-route-map"),
    ):
        doc, _, _ = convert(one, use)
        action = statement(doc)["entry"][0]["action"]
        assert action["local-preference"] == {"set": 200}
    match = [(BGP + "match-local-preference", {BGP + "local-preference": 200})]
    asks = a_map(
        entry(10, sets=sets, **{"exit-policy": "next"}), entry(20, match=match)
    )
    (why,) = refusals(asks, bound("export-route-map"))
    assert "not sent to an external neighbor, and" in why


def test_the_neighbors_of_a_group():
    sets = [(BGP + "set-local-preference", {BGP + "local-pref": "200"})]
    one = a_map(entry(sets=sets))
    use = bound()
    bgp = use[VRF][0]["frr-bgp:bgp"]
    (peer,) = bgp["neighbor"]
    peer["group"] = "G"
    family = peer.pop("address-family")
    family["ipv4-unicast"] = {"export-route-map": "M"}
    bgp["group"] = [{"name": "G", "address-family": family}]
    doc, _, _ = convert(one, use)
    assert statement(doc)["entry"][0]["action"] == ACCEPT
    bgp["neighbor"].append(
        {"address": "192.0.2.3", "group": "G", "remote-as": "internal"}
    )
    (why,) = refusals(one, use)
    assert "bound at both kinds" in why


def test_match_interface_any():
    match = [("frr-route-map:interface", {"interface": "any"})]
    use = bound()
    del use[VRF][0]["frr-bgp:bgp"]
    use[VRF][0]["frr-router:router"] = {
        "install-filter": {"ipv4": {"all-protocols": "M"}}
    }
    doc, notes, _ = convert(a_map(entry(match=match)), use)
    assert statement(doc)["entry"] == [{"name": "10", "action": ACCEPT}]
    assert any("match interface any is true for every route" in n for n in notes)
    (why,) = refusals(a_map(entry(match=match)), bound("export-route-map"))
    assert "the interface any" in why


def test_a_name_that_is_not_there():
    why = refusals(bound(name="GONE"), a_map(entry()))
    assert "names the route-map GONE, which is not there" in why
    match = [("frr-route-map:ipv4-prefix-list", {"list-name": "GONE"})]
    (why,) = refusals(a_map(entry(match=match)))
    assert "names the prefix-list ipv4 GONE, which is not there" in why


def test_a_classic_line_in_another_form():
    (why,) = refusals(a_map(entry()), head="router ospf\n something M\nexit\n")
    assert "names a policy in a form not known" in why
    (why,) = refusals(
        a_map(entry()), head="router bgp 1\n neighbor r1 route-map M in\nexit\n"
    )
    assert "BGP in the classic format" in why


def test_a_name_with_a_space():
    (why,) = refusals(a_map(entry(), name="M two"))
    assert "none a space" in why


def test_the_line_of_a_refusal():
    text = section(a_map(entry(10), entry(20, call="N")))
    new, result = topolicy.convert_text(text)
    assert new is None
    ((line, _),) = result.refusals
    assert '"sequence": 20' in "\n".join(text.splitlines()[line - 1 : line + 2])


def test_a_policy_that_is_there_stays():
    there = {
        POLICY: {
            "prefix-list": [{"name": "OLD"}],
            "policy-statement": [{"name": "KEEP", "default-action": ACCEPT}],
        }
    }
    doc, _, _ = convert(there, a_map(entry()))
    assert held(doc, "prefix-list", "OLD") == {}
    assert statement(doc, "KEEP") == {"name": "KEEP", "default-action": ACCEPT}
    assert statement(doc)["entry"] == [{"name": "10", "action": ACCEPT}]
    lists = {
        FILTER: {"prefix-list": [prefixes(("permit", "any"), name="OLD")]},
        LISTS: {"community-alias": [dict({"alias": "CUST"}, **pair("1:1"))]},
    }
    there[POLICY]["community-alias"] = [
        {"name": "CUST", "value": {"community": [pair("1:1")]}}
    ]
    text = section(merged(there, lists, a_map(entry(), name="KEEP")))
    new, result = topolicy.convert_text(text)
    assert new is None
    assert sorted(why.split(" of ")[0] for _, why in result.refusals) == [
        "prefix-list OLD: the new name OLD",
        "route-map KEEP: the new name KEEP",
        "the new name CUST",
    ]
    assert all(line for line, _ in result.refusals)


def test_a_converted_file_with_lines_of_daemons_stays():
    "The lines of ospfd and pimd still say route-map and prefix-list."
    head = (
        "router ospf\n redistribute static route-map M\n"
        " area 1 filter-list prefix L in\nexit\n"
        "router pim\n join-filter route-map M\nexit\n"
    )
    lists = {FILTER: {"prefix-list": [prefixes(("permit", "10.0.0.0/8"))]}}
    old = section(merged(lists, a_map(entry())), head)
    new, result = topolicy.convert_text(old)
    assert result.refusals == [] and new != old
    again, result = topolicy.convert_text(new)
    assert result.refusals == [] and again == new
    # a name that is in neither format is refused as ever
    text, result = topolicy.convert_text(
        new.replace("static route-map M", "static route-map N")
    )
    assert text is None
    assert [why for _, why in result.refusals] == [
        "names the route-map N, which is not there"
    ]


def test_a_file_without_a_policy_stays_as_it_is():
    text = section({VRF: [{"name": "default"}]})
    new, result = topolicy.convert_text(text)
    assert new == text
    assert result.refusals == result.notes == []


@pytest.mark.skipif(shutil.which("yanglint") is None, reason="no yanglint")
def test_the_command(tmp_path):
    convert_py = os.path.join(SRCDIR, "tools", "bgp-convert", "convert.py")
    good = tmp_path / "frr.conf"
    # a default of frr-system is an identity of a module it imports
    system = {"frr-system:system": {"name": "r1"}}
    old = section(merged(a_map(entry()), bound(), system))
    good.write_text(old)

    def run(*args):
        return subprocess.run(
            [sys.executable, convert_py, "policy", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            check=False,
        )

    proc = run("--check", str(good))
    assert proc.stderr == ""
    assert proc.returncode == 0 and good.read_text() == old
    proc = run(str(good))
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "frr.conf.before-policy").read_text() == old
    assert json.loads(good.read_text().split(conffile.DIVIDER)[1])[POLICY]
    bad = tmp_path / "bad.conf"
    bad.write_text(section(a_map(entry(call="N"))))
    text = bad.read_text()
    proc = run(str(bad))
    assert proc.returncode == 1
    assert "a call is not converted" in proc.stderr and "bad.conf:" in proc.stderr
    assert bad.read_text() == text
    assert not (tmp_path / "bad.conf.before-policy").exists()


@pytest.mark.parametrize("step", ["replace", "fsync", "copystat"])
def test_a_step_that_fails_leaves_the_file_as_it_was(tmp_path, monkeypatch, step):
    name = tmp_path / "frr.conf"
    old = section(a_map(entry()))
    name.write_text(old)
    args = argparse.Namespace(file=str(name), check=False, unchecked=True, yang="")

    def fails(*_, **__):
        raise OSError("no space left")

    where = convert_tool.shutil if step == "copystat" else convert_tool.os
    with monkeypatch.context() as patch:
        patch.setattr(where, step, fails)
        assert convert_tool.cmd_policy(args) == 1
    assert [p.name for p in tmp_path.iterdir()] == ["frr.conf"]
    assert name.read_text() == old
    assert convert_tool.cmd_policy(args) == 0
    assert (tmp_path / "frr.conf.before-policy").read_text() == old
    assert name.read_text() != old


@pytest.mark.skipif(shutil.which("yanglint") is None, reason="no yanglint")
def test_all_that_the_cases_made_is_valid(tmp_path):
    "The new modules take every document that the cases above made."
    if not MADE:
        convert(a_map(entry()), bound())
    dirs = convert_tool.modules(os.path.join(SRCDIR, "yang"))
    command = ["yanglint", "-t", "config"]
    for directory in dirs:
        command += ["-p", directory]
    modules = set()
    files = []
    for at, doc in enumerate(MADE):
        modules.update(model.module_files(doc, dirs))
        name = tmp_path / ("%03d.json" % at)
        name.write_text(json.dumps(doc))
        files.append(str(name))
    # each file is checked by itself, the modules are read once
    proc = subprocess.run(
        command + sorted(modules) + files,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout[:2000]
