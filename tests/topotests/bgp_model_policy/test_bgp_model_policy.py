#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The match lists and the community aliases of BGP through the model.

r1 runs bgpd in model mode (bgpd --model): a commit of
/frr-bgp-policy:bgp-policy makes, changes and ends AS path lists, the
three kinds of community lists and the aliases. The classic list commands
are no commands there. What bgpd holds is read from "show bgp state-text",
the state as the text of the classic commands.
"""

import json

import pytest
from lib.md_cli import md_ok
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    edit_refused,
    native_edit_ok,
    vtysh_lines,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

POLICY = "/frr-bgp-policy:bgp-policy"
MODULE = "frr-bgp-policy:bgp-policy"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def lines(router, start):
    "The lines of bgpd's state that start with start, in bgpd's order."
    out = router.vtysh_cmd("show bgp state-text")
    return [line.strip() for line in out.splitlines() if line.strip().startswith(start)]


def state_is(router, start, want):
    """A check for edit_refused(): bgpd's lines that start with start are
    want, in bgpd's order. It asserts by itself."""

    def check():
        got = lines(router, start)
        assert got == want, "bgpd shows %s where %s was due" % (got, want)

    return check


def entry(sequence, action, **values):
    out = {"sequence": sequence, "action": action}
    out.update({name.replace("_", "-"): value for name, value in values.items()})
    return out


def test_the_configuration_loads(tgen):
    "vtysh -f /etc/frr/frr.conf exits 0 on the model-mode router."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


def test_the_classic_list_commands_are_none_in_model_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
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
    assert lines(r1, "bgp ") == []


def test_as_path_list(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start = "bgp as-path access-list"
    one = entry(5, "permit", regex="^65001_")
    two = entry(10, "deny", regex="_65002$")
    edit_ok(
        r1,
        "merge",
        POLICY,
        {MODULE: {"as-path-list": [{"name": "AP1", "entry": [one, two]}]}},
    )
    assert lines(r1, start) == [
        start + " AP1 seq 5 permit ^65001_",
        start + " AP1 seq 10 deny _65002$",
    ]
    # an entry changes, another list is made
    one = entry(5, "deny", regex="^65003 65004$")
    other = {"name": "AP2", "entry": [entry(7, "permit", regex="^$")]}
    edit_ok(
        r1,
        "merge",
        POLICY,
        {MODULE: {"as-path-list": [{"name": "AP1", "entry": [one]}, other]}},
    )
    assert lines(r1, start) == [
        start + " AP1 seq 5 deny ^65003 65004$",
        start + " AP1 seq 10 deny _65002$",
        start + " AP2 seq 7 permit ^$",
    ]
    # an entry in front of the others, an entry goes
    edit_ok(
        r1,
        "merge",
        POLICY,
        {
            MODULE: {
                "as-path-list": [
                    {"name": "AP1", "entry": [entry(1, "permit", regex="^65009_")]}
                ]
            }
        },
    )
    edit_ok(r1, "delete", POLICY + "/as-path-list[name='AP1']/entry[sequence='10']")
    assert lines(r1, start) == [
        start + " AP1 seq 1 permit ^65009_",
        start + " AP1 seq 5 deny ^65003 65004$",
        start + " AP2 seq 7 permit ^$",
    ]
    edit_ok(r1, "delete", POLICY + "/as-path-list[name='AP1']")
    assert lines(r1, start) == [start + " AP2 seq 7 permit ^$"]
    edit_ok(r1, "delete", POLICY + "/as-path-list[name='AP2']")
    assert lines(r1, start) == []


@pytest.mark.parametrize(
    "entries,message",
    [
        ([entry(5, "permit", regex="[")], "can't compile regexp ["),
        (
            [entry(5, "permit", regex="abc")],
            "Invalid character in as-path access-list abc",
        ),
        (
            [entry(5, "permit", regex="^65001_"), entry(9, "permit", regex="^65001_")],
            "as-path-list APR: entry 9 repeats entry 5",
        ),
    ],
    ids=["regex-does-not-compile", "character-not-allowed", "entry-repeats-another"],
)
def test_an_as_path_list_bgpd_does_not_take_is_refused(tgen, entries, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        POLICY,
        {MODULE: {"as-path-list": [{"name": "APR", "entry": entries}]}},
        message,
        POLICY,
        unchanged=state_is(r1, "bgp as-path access-list", []),
    )


def community(high, low):
    return {"global-admin": high, "local-admin": low}


def large(one, two, three):
    return {"global-admin": one, "local-data-1": two, "local-data-2": three}


# The three kinds of community lists: the list of the model, the start of
# the classic line, two standard entries with the text bgpd shows for their
# values, and a regular expression for an expanded list.
KINDS = [
    (
        "community-list",
        "bgp community-list",
        (
            {"community": [community(65001, 100)], "well-known": ["no-export"]},
            "65001:100 no-export",
        ),
        (
            {"community": [community(65001, 200)], "well-known": ["local-as"]},
            "65001:200 local-AS",
        ),
        "^65002:[0-9]+$",
    ),
    (
        "large-community-list",
        "bgp large-community-list",
        (
            {"large-community": [large(65001, 1, 1), large(65001, 2, 2)]},
            "65001:1:1 65001:2:2",
        ),
        ({"large-community": [large(4200000000, 3, 3)]}, "4200000000:3:3"),
        "^65002:[0-9]+:1$",
    ),
    (
        "extended-community-list",
        "bgp extcommunity-list",
        (
            {
                "route-target": {"as2": [community(65001, 1)]},
                "route-origin": {"ipv4": [community("10.0.0.1", 3)]},
            },
            "rt 65001:1 soo 10.0.0.1:3",
        ),
        ({"route-target": {"as4": [community(4200000000, 4)]}}, "rt 4200000000:4"),
        "^RT:65002:[0-9]+$",
    ),
]


@pytest.mark.parametrize("node,start,first,second,regex", KINDS)
def test_a_community_list(tgen, node, start, first, second, regex):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    here = "%s/%s[name='L1']" % (POLICY, node)

    def put(kind, entries):
        edit_ok(
            r1,
            "replace",
            here,
            {
                "frr-bgp-policy:"
                + node: [{"name": "L1", "type": kind, "entry": entries}]
            },
        )

    assert lines(r1, start) == []
    put("standard", [entry(5, "permit", **first[0]), entry(10, "deny", **second[0])])
    assert lines(r1, start) == [
        "%s standard L1 seq 5 permit %s" % (start, first[1]),
        "%s standard L1 seq 10 deny %s" % (start, second[1]),
    ]
    # the entries change places and actions
    put("standard", [entry(5, "deny", **second[0]), entry(10, "permit", **first[0])])
    assert lines(r1, start) == [
        "%s standard L1 seq 5 deny %s" % (start, second[1]),
        "%s standard L1 seq 10 permit %s" % (start, first[1]),
    ]
    # the list becomes one of regular expressions, in one commit
    put("expanded", [entry(7, "permit", regex=regex)])
    assert lines(r1, start) == ["%s expanded L1 seq 7 permit %s" % (start, regex)]
    # what bgpd does not take is refused, and the list stays
    kept = lines(r1, start)
    for entries, message in (
        ([entry(7, "permit", regex="[")], "its value is not one bgpd reads"),
        (
            [entry(7, "permit", regex=regex), entry(8, "permit", regex=regex)],
            "entry 8: it repeats an entry in front of it",
        ),
    ):
        edit_refused(
            r1,
            "replace",
            here,
            {
                "frr-bgp-policy:"
                + node: [{"name": "L1", "type": "expanded", "entry": entries}]
            },
            message,
            POLICY,
            unchanged=state_is(r1, start, kept),
        )
    edit_refused(
        r1,
        "replace",
        here,
        {
            "frr-bgp-policy:"
            + node: [
                {
                    "name": "L1",
                    "type": "standard",
                    "entry": [
                        entry(5, "permit", **first[0]),
                        entry(6, "permit", **first[0]),
                    ],
                }
            ]
        },
        "entry 6: it repeats an entry in front of it",
        POLICY,
        unchanged=state_is(r1, start, kept),
    )
    edit_ok(r1, "delete", here)
    assert lines(r1, start) == []


def test_aliases(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start = "bgp community alias"

    def alias(high, low, name):
        return dict(community(high, low), alias=name)

    def shown():
        return sorted(lines(r1, start))

    def pairs_are(want):
        "A check for edit_refused(): bgpd holds exactly the pairs of want."

        def check():
            assert shown() == want, "bgpd shows %s where %s was due" % (shown(), want)

        return check

    edit_ok(
        r1,
        "merge",
        POLICY,
        {
            MODULE: {
                "community-alias": [
                    alias(65001, 100, "CUST"),
                    alias(65001, 200, "PEER"),
                ],
                "large-community-alias": [dict(large(65001, 1, 1), alias="BIG")],
            }
        },
    )
    assert shown() == [
        start + " 65001:100 CUST",
        start + " 65001:1:1 BIG",
        start + " 65001:200 PEER",
    ]
    # two aliases change places in one commit
    edit_ok(
        r1,
        "merge",
        POLICY,
        {
            MODULE: {
                "community-alias": [
                    alias(65001, 100, "PEER"),
                    alias(65001, 200, "CUST"),
                ]
            }
        },
    )
    swapped = [
        start + " 65001:100 PEER",
        start + " 65001:1:1 BIG",
        start + " 65001:200 CUST",
    ]
    assert shown() == swapped
    # an alias names one community, of both kinds together
    edit_refused(
        r1,
        "merge",
        POLICY,
        {MODULE: {"large-community-alias": [dict(large(65001, 2, 2), alias="PEER")]}},
        "The alias PEER names a community and a large community",
        POLICY,
        unchanged=pairs_are(swapped),
    )
    # one goes and its name is given to another, in one commit
    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            "edit delete %s/community-alias[global-admin='65001'][local-admin='100']"
            % POLICY,
            "edit merge %s %s"
            % (
                POLICY,
                json.dumps(
                    {
                        MODULE: {
                            "large-community-alias": [
                                dict(large(65001, 1, 1), alias="PEER")
                            ]
                        }
                    },
                    separators=(",", ":"),
                ),
            ),
            "commit",
            "quit-config",
        ],
    )
    assert "error" not in out.lower(), out
    assert shown() == [start + " 65001:1:1 PEER", start + " 65001:200 CUST"]
    edit_ok(r1, "delete", POLICY + "/community-alias")
    edit_ok(r1, "delete", POLICY + "/large-community-alias")
    assert shown() == []


def test_a_route_map_of_the_model_uses_a_list_of_the_model(tgen):
    """A route-map and a prefix-list of mgmtd reach a bgpd in model mode
    (mgmtd's native edit: they have no front end of the model yet). A
    route-map clause names an as-path list of the model. Their text is no
    command of bgpd in model mode."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start = "bgp as-path access-list APRM"
    held = [start + " seq 5 permit ^65001_"]
    edit_ok(
        r1,
        "merge",
        POLICY,
        {
            MODULE: {
                "as-path-list": [
                    {"name": "APRM", "entry": [entry(5, "permit", regex="^65001_")]}
                ]
            }
        },
    )
    assert lines(r1, start) == held
    for line in (
        "ip prefix-list PL1 seq 5 permit 10.0.0.0/8 le 24",
        "route-map RM1 permit 10",
    ):
        status, out, err = r1.net.cmd_status(
            "vtysh -d bgpd -c 'configure terminal' -c '%s'" % line, warn=False
        )
        out += err
        assert status != 0 and "Unknown command" in out, "%s: %s" % (line, out)
    rm1 = {
        "name": "RM1",
        "entry": [
            {
                "sequence": 10,
                "action": "permit",
                "match-condition": [
                    {
                        "condition": "frr-bgp-route-map:as-path-list",
                        "rmap-match-condition": {"frr-bgp-route-map:list-name": "APRM"},
                    },
                    {
                        "condition": "frr-route-map:ipv4-prefix-list",
                        "rmap-match-condition": {"list-name": "PL1"},
                    },
                ],
                "set-action": [
                    {
                        "action": "frr-bgp-route-map:set-local-preference",
                        "rmap-set-action": {"frr-bgp-route-map:local-pref": "200"},
                    }
                ],
            }
        ],
    }
    pl1 = {
        "type": "ipv4",
        "name": "PL1",
        "entry": [
            {
                "sequence": 5,
                "action": "permit",
                "ipv4-prefix": "10.0.0.0/8",
                "ipv4-prefix-length-lesser-or-equal": 24,
            }
        ],
    }
    native_edit_ok(
        r1,
        "merge",
        "/",
        {
            "frr-route-map:lib": {"route-map": [rm1]},
            "frr-filter:lib": {"prefix-list": [pl1]},
        },
    )
    shown = r1.vtysh_cmd("show route-map RM1", daemon="bgpd")
    for text in ("as-path APRM", "ip address prefix-list PL1", "local-preference 200"):
        assert text in shown, shown
    assert "10.0.0.0/8 le 24" in r1.vtysh_cmd("show ip prefix-list PL1", daemon="bgpd")
    assert lines(r1, start) == held
    native_edit_ok(r1, "remove", "/frr-route-map:lib/route-map[name='RM1']")
    native_edit_ok(r1, "remove", "/frr-filter:lib/prefix-list[type='ipv4'][name='PL1']")
    shown = r1.vtysh_cmd("show route-map RM1", daemon="bgpd")
    assert "'route-map RM1' not found" in shown, shown
    assert lines(r1, start) == held
    edit_ok(r1, "delete", POLICY + "/as-path-list[name='APRM']")
    assert lines(r1, start) == []


@retry(retry_timeout=30)
def wait_lines(router, want):
    got = lines(router, "bgp ")
    return None if sorted(got) == sorted(want) else "bgpd shows %s" % got


def test_saved_lists_are_there_after_a_restart(tgen):
    "write memory keeps the lists, a restart of the router applies them."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    data = {
        "as-path-list": [
            {"name": "AP1", "entry": [entry(5, "permit", regex="^65001_")]}
        ],
        "community-list": [
            {
                "name": "CL1",
                "type": "standard",
                "entry": [entry(5, "permit", community=[community(65001, 100)])],
            }
        ],
        "large-community-list": [
            {
                "name": "LC1",
                "type": "expanded",
                "entry": [entry(5, "deny", regex="^65002:")],
            }
        ],
        "extended-community-list": [
            {
                "name": "EC1",
                "type": "standard",
                "entry": [
                    entry(5, "permit", route_target={"as2": [community(65001, 1)]})
                ],
            }
        ],
        "community-alias": [dict(community(65001, 100), alias="CUST")],
    }
    want = [
        "bgp as-path access-list AP1 seq 5 permit ^65001_",
        "bgp community-list standard CL1 seq 5 permit 65001:100",
        "bgp large-community-list expanded LC1 seq 5 deny ^65002:",
        "bgp extcommunity-list standard EC1 seq 5 permit rt 65001:1",
        "bgp community alias 65001:100 CUST",
    ]
    edit_ok(r1, "merge", POLICY, {MODULE: data})
    assert wait_lines(r1, want) is None
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.stop()
    r1.start()
    config_loads_ok(r1)
    assert wait_backend(r1) is None
    assert wait_lines(r1, want) is None
    # bgpd writes no classic line of them: the model section holds the lists
    running = r1.vtysh_cmd("show running-config").splitlines()
    assert [line for line in running if line.startswith("bgp ")] == [], running
