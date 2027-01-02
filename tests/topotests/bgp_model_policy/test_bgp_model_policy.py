#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The match lists and the community aliases of BGP through the model.

r1 runs bgpd in model mode (bgpd --model): a commit of /frr-policy:policy
makes, changes and ends AS path lists, the lists of the three kinds of
communities, of values and of patterns, and the aliases. The classic list
commands are no commands there. What bgpd holds is read from its shows.
"""

import json
import os
import sys

import pytest
from lib.md_cli import md_ok
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    edit_refused,
    edits_ok,
    native_edit_ok,
    vtysh_lines,
)
from lib.policy_statements import (
    ROOT,
    as_path_list,
    at,
    at_prefix_list,
    at_statement,
    communities,
    entry,
    large_communities,
    listed,
    policy,
    prefix_list,
    regex_list,
    statement,
    written,
)
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from model_lists import (
    aliases,
    as_path_lists,
    everything,
    is_held,
    value_lists,
    wait_backend,
    wait_held,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def test_the_configuration_loads(r1):
    "vtysh -f /etc/frr/frr.conf exits 0 on the model-mode router."
    config_loads_ok(r1)


def test_the_classic_list_commands_are_none_in_model_mode(r1):
    assert wait_backend(r1) is None
    for command in (
        "bgp as-path access-list AP1 permit ^65001_",
        "bgp community-list standard CL1 permit 65001:100",
        "bgp large-community-list standard LC1 permit 65001:1:1",
        "bgp extcommunity-list standard EC1 permit rt 65001:1",
        "bgp community alias 65001:100 CUST",
    ):
        _, out = vtysh_lines(r1, ["configure terminal", command])
        assert "Unknown command" in out, out
    assert everything(r1) == {}


def test_as_path_list(r1):
    one = (5, "permit", "^65001_")
    two = (10, "deny", "_65002$")
    edit_ok(r1, "merge", ROOT, policy(as_path_list("AP1", one, two)))
    assert as_path_lists(r1) == {
        "AP1": [("5", "permit", "^65001_"), ("10", "deny", "_65002$")]
    }
    # an entry changes, another list is made
    lists = policy(
        as_path_list("AP1", (5, "deny", "^65003 65004$")),
        as_path_list("AP2", (7, "permit", "^$")),
    )
    edit_ok(r1, "merge", ROOT, lists)
    changed = ("5", "deny", "^65003 65004$")
    assert as_path_lists(r1) == {
        "AP1": [changed, ("10", "deny", "_65002$")],
        "AP2": [("7", "permit", "^$")],
    }
    # a new entry goes behind the others, whatever its name, an entry goes
    edit_ok(r1, "merge", ROOT, policy(as_path_list("AP1", (1, "permit", "^65009_"))))
    edit_ok(r1, "delete", at("as-path-list", "AP1", 10))
    last = ("1", "permit", "^65009_")
    assert as_path_lists(r1)["AP1"] == [changed, last]
    # the entries change places
    edit_ok(r1, *written(as_path_list("AP1", last, changed)))
    assert as_path_lists(r1)["AP1"] == [last, changed]
    edit_ok(r1, "delete", at("as-path-list", "AP1"))
    assert as_path_lists(r1) == {"AP2": [("7", "permit", "^$")]}
    edit_ok(r1, "delete", at("as-path-list", "AP2"))
    assert as_path_lists(r1) == {}


# The three kinds of community lists: the list of the model, two contents
# with the members that bgpd shows of them, and a pattern.
KINDS = [
    (
        "community",
        (communities("65001:100 no-export"), ["65001:100", "no-export"]),
        (communities("65001:200 local-as"), ["65001:200", "local-as"]),
        "^65002:[0-9]+$",
    ),
    (
        "large-community",
        (large_communities("65001:1:1 65001:2:2"), ["65001:1:1", "65001:2:2"]),
        (large_communities("4200000000:3:3"), ["4200000000:3:3"]),
        "^65002:[0-9]+:1$",
    ),
    (
        "extended-community",
        (
            {
                "route-target": {"as2": [{"global-admin": 65001, "local-admin": 1}]},
                "route-origin": {
                    "ipv4": [{"global-admin": "10.0.0.1", "local-admin": 3}]
                },
            },
            ["route-target as2 65001:1", "route-origin ipv4 10.0.0.1:3"],
        ),
        (
            {"route-target": {"as4": [{"global-admin": 4200000000, "local-admin": 4}]}},
            ["route-target as4 4200000000:4"],
        ),
        "^RT:65002:[0-9]+$",
    ),
]


@pytest.mark.parametrize(
    "word,first,second,pattern", KINDS, ids=[case[0] for case in KINDS]
)
def test_a_community_list(r1, word, first, second, pattern):
    kind, patterns = word + "-list", word + "-regex-list"

    def members():
        return {name: sorted(held) for name, held in value_lists(r1, kind).items()}

    assert value_lists(r1, kind) == {} and value_lists(r1, patterns) == {}
    edit_ok(r1, *written(listed(kind, "L1", **first[0])))
    assert members() == {"L1": sorted(first[1])}
    # other values in its place, then the first ones beside them
    edit_ok(r1, *written(listed(kind, "L1", **second[0])))
    assert members() == {"L1": sorted(second[1])}
    edit_ok(r1, "merge", ROOT, policy(listed(kind, "L1", **first[0])))
    assert members() == {"L1": sorted(first[1] + second[1])}

    # the list of values becomes one of patterns, in one commit
    edits_ok(
        r1,
        [
            ("delete", at(kind, "L1"), None),
            written(regex_list(patterns, "L1", pattern)),
        ],
    )
    kept = {patterns: {"L1": [pattern]}}
    assert everything(r1) == kept

    # what no daemon can compile is refused, and the list stays
    edit_refused(
        r1,
        *written(regex_list(patterns, "L1", pattern, "[")),
        '%s "L1": can\'t compile regexp [' % patterns,
        ROOT,
        unchanged=is_held(r1, kept),
    )
    edit_ok(r1, "delete", at(patterns, "L1"))
    assert everything(r1) == {}


def alias(value, name):
    return listed("community-alias", name, value=communities(value))


def large_alias(value, name):
    return listed("large-community-alias", name, value=large_communities(value))


def test_aliases(r1):
    made = policy(
        alias("65001:100", "CUST"),
        alias("65001:200", "PEER"),
        large_alias("65001:1:1", "BIG"),
    )
    edit_ok(r1, "merge", ROOT, made)
    assert aliases(r1) == {"65001:100": "CUST", "65001:200": "PEER", "65001:1:1": "BIG"}
    # two aliases change places in one commit
    edits_ok(
        r1, [written(alias("65001:100", "PEER")), written(alias("65001:200", "CUST"))]
    )
    swapped = {"65001:100": "PEER", "65001:200": "CUST", "65001:1:1": "BIG"}
    assert aliases(r1) == swapped
    # an alias names one community, of both kinds together
    edit_refused(
        r1,
        "merge",
        ROOT,
        policy(large_alias("65001:2:2", "PEER")),
        "The alias PEER names a community and a large community",
        ROOT,
        unchanged=is_held(r1, {"alias": swapped}),
    )
    # two go and the name of one is given to another, in one commit
    data = policy(large_alias("65001:1:1", "PEER"))
    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            "edit delete %s" % at("community-alias", "PEER"),
            "edit delete %s" % at("large-community-alias", "BIG"),
            "edit merge %s %s" % (ROOT, json.dumps(data, separators=(",", ":"))),
            "commit",
            "quit-config",
        ],
    )
    assert "error" not in out.lower(), out
    assert aliases(r1) == {"65001:200": "CUST", "65001:1:1": "PEER"}
    edit_ok(r1, "delete", at("community-alias", "CUST"))
    edit_ok(r1, "delete", at("large-community-alias", "PEER"))
    assert aliases(r1) == {}


def test_a_policy_of_the_model_uses_a_list_of_the_model(r1):
    """A policy and a prefix-list of mgmtd reach a bgpd in model mode. A
    condition names an as-path list of the model. Their text is no command of
    bgpd in model mode."""
    held = {"APRM": [("5", "permit", "^65001_")]}
    edit_ok(r1, "merge", ROOT, policy(as_path_list("APRM", *held["APRM"])))
    assert as_path_lists(r1) == held
    for line in (
        "ip prefix-list PL1 seq 5 permit 10.0.0.0/8 le 24",
        "route-map RM1 permit 10",
    ):
        status, out, err = r1.net.cmd_status(
            "vtysh -d bgpd -c 'configure terminal' -c '%s'" % line, warn=False
        )
        out += err
        assert status != 0 and "Unknown command" in out, "%s: %s" % (line, out)

    asked = {"as-path": {"list": "APRM"}, "prefix-list": "PL1"}
    taken = entry(10, asked, {"local-preference": {"set": 200}})
    made = policy(
        statement("RM1", taken, default="reject"),
        prefix_list("PL1", ("10.0.0.0/8", "through", 24)),
    )
    native_edit_ok(r1, "merge", "/", made)
    shown = r1.vtysh_cmd("show route-map RM1", daemon="bgpd")
    for text in ("as-path/list APRM", "prefix-list PL1", "local-preference/set 200"):
        assert text in shown, shown
    shown = r1.vtysh_cmd("show ip prefix-list PL1", daemon="bgpd")
    assert "10.0.0.0/8" in shown and "24" in shown, shown
    assert as_path_lists(r1) == held

    native_edit_ok(r1, "remove", at_statement("RM1"))
    native_edit_ok(r1, "remove", at_prefix_list("PL1"))
    shown = r1.vtysh_cmd("show route-map RM1", daemon="bgpd")
    assert "'route-map RM1' not found" in shown, shown
    assert as_path_lists(r1) == held
    edit_ok(r1, "delete", at("as-path-list", "APRM"))
    assert as_path_lists(r1) == {}


def test_saved_lists_are_there_after_a_restart(r1):
    "write memory keeps the lists, a restart of the router applies them."
    target = {"as2": [{"global-admin": 65001, "local-admin": 1}]}
    data = policy(
        as_path_list("AP1", (5, "permit", "^65001_")),
        listed("community-list", "CL1", **communities("65001:100")),
        regex_list("large-community-regex-list", "LC1", "^65002:"),
        listed("extended-community-list", "EC1", **{"route-target": target}),
        alias("65001:100", "CUST"),
    )
    want = {
        "as-path-list": {"AP1": [("5", "permit", "^65001_")]},
        "community-list": {"CL1": ["65001:100"]},
        "large-community-regex-list": {"LC1": ["^65002:"]},
        "extended-community-list": {"EC1": ["route-target as2 65001:1"]},
        "alias": {"65001:100": "CUST"},
    }
    edit_ok(r1, "merge", ROOT, data)
    assert wait_held(r1, want) is None
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.stop()
    r1.start()
    config_loads_ok(r1)
    assert wait_backend(r1) is None
    assert wait_held(r1, want) is None
    # bgpd writes no classic line of them: the model section holds the lists
    shown = r1.vtysh_cmd("show running-config").splitlines()
    assert [line for line in shown if line.startswith("bgp ")] == [], shown
