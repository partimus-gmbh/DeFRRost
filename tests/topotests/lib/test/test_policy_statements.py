# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the builders and the readers of lib/policy_statements.py make, against the
data of /policy written out here.
"""

import pytest

from lib import policy_statements as ps

METRIC = {"type": "accept", "metric": {"set": 5}}


def test_a_policy():
    assert ps.policy(
        ps.statement(
            "S",
            ps.entry(10, {"prefix-list": "P"}, {"metric": {"set": 5}}),
            ps.entry("rest", {}, "reject"),
            default="accept",
        ),
        ps.prefix_list("P", "10.0.0.0/24"),
        ps.statement("T"),
    ) == {
        "frr-policy:policy": {
            "policy-statement": [
                {
                    "name": "S",
                    "entry": [
                        {"name": "10", "action": METRIC, "from": {"prefix-list": "P"}},
                        {"name": "rest", "action": {"type": "reject"}},
                    ],
                    "default-action": {"type": "accept"},
                },
                {"name": "T"},
            ],
            "prefix-list": [
                {
                    "name": "P",
                    "prefix": [{"ip-prefix": "10.0.0.0/24", "type": "exact"}],
                }
            ],
        }
    }


def test_the_type_of_an_action():
    held = ps.entry("a", {}, {"type": "next-entry", "tag": 7})
    assert held["action"] == {"type": "next-entry", "tag": 7}
    changed = ps.statement("S", default={"metric": {"set": 5}})
    assert changed["default-action"] == METRIC


def test_prefixes():
    held = ps.prefix_list(
        "P",
        ("10.0.0.0/8", "orlonger"),
        ("10.0.0.0/8", "longer"),
        ("2001:db8::/32", "through", 48),
        ("10.0.0.0/8", "range", 16, 24),
    )
    assert held["prefix"] == [
        {"ip-prefix": "10.0.0.0/8", "type": "orlonger"},
        {"ip-prefix": "10.0.0.0/8", "type": "longer"},
        {"ip-prefix": "2001:db8::/32", "type": "through", "max-length": 48},
        {
            "ip-prefix": "10.0.0.0/8",
            "type": "range",
            "min-length": 16,
            "max-length": 24,
        },
    ]
    assert ps.prefix_list("NONE") == {"name": "NONE"}


def test_other_kinds():
    path = ps.as_path_list("A", (5, "deny", "_65001_"), ("all", "permit", ".*"))
    assert path["entry"] == [
        {"name": "5", "action": "deny", "regular-expression": "_65001_"},
        {"name": "all", "action": "permit", "regular-expression": ".*"},
    ]
    held = ps.listed("community-list", "C", well_known=["no-export"])
    assert ps.policy(held, path) == {
        ps.POLICY: {
            "community-list": [{"name": "C", "well-known": ["no-export"]}],
            "as-path-list": [path],
        }
    }


def test_communities():
    values = [
        {"global-admin": 64500, "local-admin": 1},
        {"global-admin": 0, "local-admin": 0},
    ]
    assert ps.communities("64500:1 0:0 no-export") == {
        "community": values,
        "well-known": ["no-export"],
    }
    assert ps.communities("blackhole") == {"well-known": ["blackhole"]}
    held = ps.community_list("C", "64500:1 0:0")
    assert (held.kind, held) == ("community-list", {"name": "C", "community": values})


def test_large_communities():
    values = [
        {"global-admin": 1, "local-data-1": 2, "local-data-2": 3},
        {"global-admin": 1, "local-data-1": 2, "local-data-2": 4},
    ]
    assert ps.large_communities("1:2:3 1:2:4") == {"large-community": values}
    held = ps.large_community_list("L", "1:2:3 1:2:4")
    assert held.kind == "large-community-list"
    assert held == {"name": "L", "large-community": values}


def test_patterns_of_communities():
    held = ps.regex_list("community-regex-list", "R", "^64500:", "0$")
    assert held.kind == "community-regex-list"
    assert held == {"name": "R", "regular-expression": ["^64500:", "0$"]}


def test_a_part_of_the_tree():
    one = ps.entry("a", {}, "reject")
    held = ps.statement("S", one)
    assert ps.alone(held) == {"frr-policy:policy-statement": [held]}
    assert ps.entry_alone(one) == {"frr-policy:entry": [one]}
    assert ps.written(held) == (
        "replace",
        "/frr-policy:policy/policy-statement[name='S']",
        {"frr-policy:policy-statement": [held]},
    )


def test_paths():
    assert ps.at("mac-list") == "/frr-policy:policy/mac-list"
    assert ps.at_statement("S", 10) == (
        "/frr-policy:policy/policy-statement[name='S']/entry[name='10']"
    )
    assert ps.at_prefix_list("P") == "/frr-policy:policy/prefix-list[name='P']"
    assert ps.at_prefix_list("P", "10.0.0.0/8", "longer") == (
        "/frr-policy:policy/prefix-list[name='P']"
        "/prefix[ip-prefix='10.0.0.0/8'][type='longer']"
    )


def test_access_lists():
    held = ps.access_list(
        "ipv6", "A", (5, "deny", "2001:db8::/32"), (10, "permit", "any")
    )
    assert ps.access_lists(held) == {
        "frr-filter:lib": {
            "access-list": [
                {
                    "type": "ipv6",
                    "name": "A",
                    "entry": [
                        {
                            "sequence": 5,
                            "action": "deny",
                            "ipv6-prefix": "2001:db8::/32",
                        },
                        {"sequence": 10, "action": "permit", "any": [None]},
                    ],
                }
            ]
        }
    }
    host = {"host": "10.0.0.1", "destination-any": [None]}
    assert ps.access_list("ipv4", "H", (5, "permit", host))["entry"] == [
        {
            "sequence": 5,
            "action": "permit",
            "host": "10.0.0.1",
            "destination-any": [None],
        }
    ]
    assert ps.at_access_list("ipv6", "A", 5) == (
        "/frr-filter:lib/access-list[type='ipv6'][name='A']/entry[sequence='5']"
    )


def test_reading():
    last, first = ps.entry(5, {}), ps.entry(20, {}, "reject")
    lists = [ps.prefix_list("P", "10.2.0.0/16", "10.1.0.0/16"), ps.prefix_list("NONE")]
    maps = [ps.statement("T"), ps.statement("S", first, last)]
    tree = ps.policy(*maps, *lists)[ps.POLICY]
    assert ps.names(tree, "policy-statement") == ["S", "T"]
    assert ps.names(tree, "mac-list") == []
    # the order is that of the configuration and not that of the names
    assert ps.entries(tree, "policy-statement", "S") == ["20", "5"]
    assert ps.entries(tree, "policy-statement", "T") == []
    assert ps.entries(tree, "policy-statement", "U") is None
    assert ps.found(tree, "policy-statement", "S", 20) == first
    assert ps.found(tree, "policy-statement", "S", 30) is None
    assert ps.found(tree, "policy-statement", "T") == {"name": "T"}
    assert ps.networks(tree, "P") == ["10.1.0.0/16", "10.2.0.0/16"]
    assert ps.networks(tree, "NONE") == []
    assert ps.networks(tree, "Q") is None


class Node:
    "A router that takes every edit but one with an object named BAD."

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
    "A router with a policy of its stored file, which no helper wrote."
    node = Node({"policy-statement": [{"name": "STORED"}]})

    def edit(node, op, xpath, data=None):
        assert xpath == "/frr-policy:policy"
        tree = data["frr-policy:policy"] if op == "replace" else {}
        node.edits += 1
        if any(held["name"] == "BAD" for kind in tree.values() for held in kind):
            return 3, "REFUSED\n"
        node.tree = tree
        return 0, ""

    monkeypatch.setattr(ps, "native_edit_result", edit)
    monkeypatch.setattr(ps, "running", lambda node: node.tree)
    return Tgen(node)


def of_r1(*objects):
    return {"r1": {"policy": ps.policy(*objects)[ps.POLICY]}}


def test_the_helper_writes_and_deletes(router):
    node = router.node
    one = of_r1(ps.prefix_list("P", "10.1.0.0/16"), ps.statement("S"))
    assert ps.configure(router, one) is True
    assert ps.names(node.tree, "policy-statement") == ["S", "STORED"]
    # an object is written whole: what it had before is gone
    assert ps.configure(router, of_r1(ps.prefix_list("P", "10.2.0.0/16"))) is True
    assert ps.networks(node.tree, "P") == ["10.2.0.0/16"]
    assert ps.names(node.tree, "policy-statement") == ["S", "STORED"]
    edits = node.edits
    assert ps.configure(router, of_r1(ps.prefix_list("P", "10.2.0.0/16"))) is True
    assert node.edits == edits
    assert ps.configure(router, of_r1(ps.statement("BAD"))) == "r1: REFUSED"
    assert ps.delete(router, {"r1": {"prefix-list": ["P"], "policy-statement": ["S"]}})
    assert node.tree == {"policy-statement": [{"name": "STORED"}]}
    assert ps.delete(router, {"r1": {"policy-statement": ["STORED"]}}) is True
    assert node.tree == {}


def test_the_helper_builds(router):
    assert ps.configure(router, of_r1(ps.statement("S")), build=True) is True
    assert ps.configure(router, of_r1(ps.prefix_list("P")), build=True) is True
    assert router.node.edits == 0
    assert ps.flush(router, ["r1", "r2"]) is True
    assert router.node.edits == 1
    assert ps.names(router.node.tree, "policy-statement") == ["S", "STORED"]
    assert ps.names(router.node.tree, "prefix-list") == ["P"]
    assert ps.flush(router, ["r1"]) is True
    assert router.node.edits == 1
