#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Route-maps and access- and prefix-lists in the MD-CLI.

frr-route-map and frr-filter are model-driven, and both have a top-level
container lib. The clauses of a route-map come from augment modules, and
several of them add a leaf of the same name below the same parent (list-name,
source-protocol, ipv4-address, ipv6-address, metric-type), or an identity of
the same name to the same base (source-protocol, metric-type). A name that
several modules carry in one place is typed and shown as module:name, a bare
name there is refused with the choices. A name only one module carries there
is typed and shown bare.
"""

import json
import os

import pytest
from lib.md_cli import body, md_ok, terminal
from lib.mgmt_edit import datastore
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

RMAP = "/configure frr-route-map:lib"
FILTER = "/configure frr-filter:lib"
RM = RMAP + ' route-map "RM"'

# One clause per entry: (sequence, list, identity as typed, module of the
# value leaf, leaf as typed, value). The identity's module is the one before
# the colon, frr-route-map without one.
CLAUSES = [
    (10, "match-condition", "ipv4-prefix-list", "frr-route-map", "list-name", "PL"),
    (
        20,
        "match-condition",
        "frr-bgp-route-map:as-path-list",
        "frr-bgp-route-map",
        "list-name",
        "ASP",
    ),
    (
        30,
        "match-condition",
        "frr-pim-route-map:ipv4-multicast-source-prefix-list",
        "frr-pim-route-map",
        "list-name",
        "PL",
    ),
    (
        40,
        "match-condition",
        "frr-bgp-route-map:source-protocol",
        "frr-bgp-route-map",
        "source-protocol",
        "static",
    ),
    (
        50,
        "match-condition",
        "frr-zebra-route-map:source-protocol",
        "frr-zebra-route-map",
        "source-protocol",
        "static",
    ),
    (60, "set-action", "ipv4-next-hop", "frr-route-map", "ipv4-address", "192.0.2.1"),
    (
        70,
        "set-action",
        "frr-bgp-route-map:ipv4-vpn-address",
        "frr-bgp-route-map",
        "ipv4-address",
        "192.0.2.2",
    ),
    # the daemons take a link-local address only here
    (80, "set-action", "ipv6-next-hop", "frr-route-map", "ipv6-address", "fe80::1"),
    (
        90,
        "set-action",
        "frr-bgp-route-map:ipv6-nexthop-global",
        "frr-bgp-route-map",
        "ipv6-address",
        "2001:db8::2",
    ),
    (
        100,
        "set-action",
        "frr-ospf6-route-map:forwarding-address",
        "frr-ospf6-route-map",
        "ipv6-address",
        "2001:db8::3",
    ),
    (
        110,
        "set-action",
        "frr-ospf-route-map:metric-type",
        "frr-ospf-route-map",
        "metric-type",
        "type-1",
    ),
    (
        120,
        "set-action",
        "frr-ospf6-route-map:metric-type",
        "frr-ospf6-route-map",
        "metric-type",
        "type-2",
    ),
]

# The lists the clauses name, typed bare where only one module has the name.
LISTS = [
    FILTER + " prefix-list ipv4 PL entry 10 action permit",
    FILTER + " prefix-list ipv4 PL entry 10 ipv4-prefix 10.0.0.0/8",
    FILTER + " access-list ipv4 AL entry 10 action deny",
    FILTER + " access-list ipv4 AL entry 10 ipv4-prefix 10.1.0.0/16",
]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "staticd", ("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


#
# helpers
#


def policy(node, name="running"):
    "The route-maps and lists of a datastore, {} for none."
    data = {}
    for xpath in ("/frr-route-map:lib", "/frr-filter:lib"):
        data.update(datastore(node, name, xpath))
    return data


def configure(node, lines):
    "Commit lines in an exclusive session of their own."
    return md_ok(node, ["edit-config exclusive"] + lines + ["commit", "quit-config"])


def clear(node):
    "Remove every route-map and list."
    lines = []
    data = policy(node)
    if "frr-route-map:lib" in data:
        lines.append("delete " + RMAP)
    if "frr-filter:lib" in data:
        lines.append("delete " + FILTER)
    if lines:
        configure(node, lines)
    assert policy(node) == {}


def session(node, lines):
    """Lines on a terminal in an exclusive session that is left without a
    commit: the output of each line. A refused line does not end it."""
    steps = [{"send": "/!md-cli"}, {"send": "edit-config exclusive"}]
    steps += [{"send": line} for line in lines]
    steps += [{"send": "discard"}, {"send": "exit all"}, {"send": "quit-config"}]
    return terminal(node, steps)[2 : 2 + len(lines)]


def refusal(out):
    "The line of out that starts with %, None without one."
    for line in out.splitlines():
        if line.startswith("%"):
            return line
    return None


def clause_line(clause):
    "The line of a clause, its value leaf named module:name."
    seq, lst, ident, module, leaf, value = clause
    return "%s entry %d %s %s rmap-%s %s:%s %s" % (
        RM,
        seq,
        lst,
        ident,
        lst,
        module,
        leaf,
        value,
    )


def entry_line(seq):
    return "%s entry %d action permit" % (RM, seq)


def entries(data):
    "The entries of route-map RM by sequence."
    maps = data.get("frr-route-map:lib", {}).get("route-map", [])
    rm = [m for m in maps if m["name"] == "RM"]
    assert len(rm) == 1, data
    return {e["sequence"]: e for e in rm[0].get("entry", [])}


def qualified(module, name):
    "A name as JSON writes it below a node of frr-route-map."
    return name if module == "frr-route-map" else module + ":" + name


#
# tests
#


def test_qualified_names(tgen):
    """Each of the five names that several modules add below one parent is
    reached as module:name in each module that has it, committed, and is
    in running under that module."""
    r1 = tgen.gears["r1"]
    clear(r1)
    lines = list(LISTS)
    for clause in CLAUSES:
        lines += [entry_line(clause[0]), clause_line(clause)]
    configure(r1, lines)

    got = entries(policy(r1))
    for seq, lst, ident, module, leaf, value in CLAUSES:
        entry = got.get(seq)
        assert entry, (seq, got)
        clauses = entry.get(lst, [])
        key = "condition" if lst == "match-condition" else "action"
        assert len(clauses) == 1, entry
        assert clauses[0][key] == ident, (ident, clauses)
        values = clauses[0]["rmap-" + lst]
        assert values == {qualified(module, leaf): value}, (seq, values)
    clear(r1)


def test_bare_names(tgen):
    """A bare name that several modules carry in one place is refused with
    a message that names the qualified choices. A bare name only one module
    carries there works as before."""
    r1 = tgen.gears["r1"]
    clear(r1)
    out = session(
        r1,
        [
            "/configure lib",
            entry_line(10),
            RM + " entry 10 match-condition ipv4-prefix-list rmap-match-condition"
            " list-name PL",
            RM + " entry 10 set-action frr-ospf-route-map:metric-type"
            " rmap-set-action metric-type type-1",
            RM + " entry 10 match-condition frr-bgp-route-map:match-community"
            " rmap-match-condition comm-list comm-list-name CL",
            "info " + RM,
        ],
    )
    for text, names in (
        (out[0], ["frr-route-map:lib", "frr-filter:lib"]),
        (
            out[2],
            [
                "frr-route-map:list-name",
                "frr-bgp-route-map:list-name",
                "frr-pim-route-map:list-name",
            ],
        ),
        (out[3], ["frr-ospf-route-map:metric-type", "frr-ospf6-route-map:metric-type"]),
    ):
        line = refusal(text)
        assert line and "ambiguous" in line, text
        for name in names:
            assert name in line, (name, line)
    assert refusal(out[1]) is None, out[1]
    assert refusal(out[4]) is None, out[4]
    assert "comm-list-name CL" in out[5], out[5]
    assert policy(r1) == {}


def test_info_round_trip(tgen):
    """info flat prints the qualified form where a bare name would be
    ambiguous: its lines typed into an empty candidate give the same
    tree. info as a tree and compare print the same names."""
    r1 = tgen.gears["r1"]
    clear(r1)
    lines = list(LISTS)
    for clause in CLAUSES:
        lines += [entry_line(clause[0]), clause_line(clause)]
    out = md_ok(
        r1,
        ["edit-config exclusive"]
        + lines
        + ["compare", "compare flat", "commit", "quit-config"],
    )
    for name in (
        "frr-route-map:lib {",
        "frr-filter:lib {",
        "frr-ospf-route-map:metric-type type-1",
        "frr-ospf6-route-map:metric-type type-2",
        "frr-bgp-route-map:list-name ASP",
        "frr-zebra-route-map:source-protocol static",
    ):
        assert name in out, (name, out)
    original = policy(r1)
    data = {}
    for place in (RMAP, FILTER):
        data.update(json.loads(body(md_ok(r1, ["info json " + place]))))
    assert data == original, data

    flat = body(md_ok(r1, ["info flat /configure"])).splitlines()
    tree = body(md_ok(r1, ["info /configure"]))
    for name in (
        "frr-route-map:lib {",
        "frr-filter:lib {",
        "frr-ospf6-route-map:ipv6-address 2001:db8::3",
        "frr-pim-route-map:list-name PL",
    ):
        assert name in tree, (name, tree)
    assert not any(line.startswith("    lib ") for line in flat), flat
    flat = [
        line.strip()
        for line in flat
        if line.startswith(("    frr-route-map:lib ", "    frr-filter:lib "))
    ]
    assert any(line.startswith("frr-route-map:lib ") for line in flat), flat
    assert any(line.startswith("frr-filter:lib ") for line in flat), flat

    clear(r1)
    configure(r1, ["/configure " + line for line in flat])
    assert policy(r1) == original
    clear(r1)


def socket_errors(r1):
    "The socket write errors mgmtd has logged."
    return r1.net.getLog("log", "mgmtd").count("write error to fd")


def test_identities(tgen):
    """A clause identity of an augment module is typed bare where only one
    module has it, as module:name where several do, and completion offers
    it in the form info prints, or qualified where the word typed is. The
    help of a list's first key logs no error in mgmtd."""
    r1 = tgen.gears["r1"]
    clear(r1)
    entry = RM + " entry 10"
    errors = socket_errors(r1)
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config exclusive"},
            {"send": entry + " action permit"},
            {
                "send": entry + " match-condition as-path-list rmap-match-condition"
                " frr-bgp-route-map:list-name ASP"
            },
            {"send": entry + " match-condition source-protocol"},
            {"send": "info " + entry},
            {"send": entry + " match-condition ?", "end": "", "until": "as-path-list"},
            {
                "send": "\x15" + entry + " set-action ?",
                "end": "",
                "until": "metric-type",
            },
            {
                "send": "\x15" + entry + " match-condition as-pa\t",
                "end": "",
                "until": "as-path-list ",
            },
            {
                "send": "\x15" + entry + " match-condition frr-bgp-route-map:as-pa\t",
                "end": "",
                "until": "frr-bgp-route-map:as-path-list ",
            },
            {
                "send": "\x15" + entry + " frr-route-map:acti\t",
                "end": "",
                "until": "frr-route-map:action ",
            },
            {"send": "\x15" + RMAP + " route-map ?", "end": "", "until": "RM"},
            {"send": "\x15discard"},
            {"send": "exit all"},
            {"send": "quit-config"},
        ],
    )
    assert refusal(res[3]) is None, res[3]
    line = refusal(res[4])
    assert line and "ambiguous" in line, res[4]
    assert "frr-bgp-route-map:source-protocol" in line, line
    assert "frr-zebra-route-map:source-protocol" in line, line
    assert 'match-condition "as-path-list" {' in res[5], res[5]

    help_match = res[6].splitlines()
    assert any(line.strip().startswith("as-path-list ") for line in help_match), res[6]
    assert any(
        line.strip().startswith("ipv4-prefix-list ") for line in help_match
    ), res[6]
    for name in (
        "frr-bgp-route-map:source-protocol",
        "frr-zebra-route-map:source-protocol",
    ):
        assert any(line.strip().startswith(name + " ") for line in help_match), res[6]
    help_set = res[7].splitlines()
    for name in ("frr-ospf-route-map:metric-type", "frr-ospf6-route-map:metric-type"):
        assert any(line.strip().startswith(name + " ") for line in help_set), res[7]
    assert "as-path-list " in res[8], res[8]
    assert "frr-bgp-route-map:as-path-list " in res[9], res[9]
    assert "frr-route-map:action " in res[10], res[10]
    assert "RM" in res[11], res[11]
    assert socket_errors(r1) == errors, "mgmtd logged a socket write error"
    assert policy(r1) == {}


def test_lists(tgen):
    """A prefix-list and an access-list created, shown, compared, committed
    and deleted."""
    r1 = tgen.gears["r1"]
    clear(r1)
    out = md_ok(
        r1,
        ["edit-config exclusive"]
        + LISTS
        + [
            "compare",
            "info " + FILTER,
            "commit",
            "info " + FILTER + " prefix-list ipv4 PL entry 10 ipv4-prefix",
            "quit-config",
        ],
    )
    assert "+   frr-filter:lib {" in out, out
    assert '+       prefix-list ipv4 "PL" {' in out, out
    assert '+       access-list ipv4 "AL" {' in out, out
    assert "    ipv4-prefix 10.0.0.0/8" in out, out
    data = policy(r1)
    assert data == {
        "frr-filter:lib": {
            "access-list": [
                {
                    "type": "ipv4",
                    "name": "AL",
                    "entry": [
                        {"sequence": 10, "action": "deny", "ipv4-prefix": "10.1.0.0/16"}
                    ],
                },
            ],
            "prefix-list": [
                {
                    "type": "ipv4",
                    "name": "PL",
                    "entry": [
                        {
                            "sequence": 10,
                            "action": "permit",
                            "ipv4-prefix": "10.0.0.0/8",
                        }
                    ],
                },
            ],
        }
    }, data

    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            "delete " + FILTER + " prefix-list ipv4 PL",
            "delete " + FILTER + " access-list ipv4 AL",
            "compare",
            "commit",
            "quit-config",
        ],
    )
    assert '-       prefix-list ipv4 "PL" {' in out, out
    assert '-       access-list ipv4 "AL" {' in out, out
    assert policy(r1) == {}


def test_three_modules(tgen):
    """A route-map with clauses of three modules in one commit, then one
    clause deleted."""
    r1 = tgen.gears["r1"]
    clear(r1)
    entry = RM + " entry 10"
    configure(
        r1,
        LISTS[:2]
        + [
            entry + " action permit",
            entry + " match-condition ipv4-prefix-list rmap-match-condition"
            " frr-route-map:list-name PL",
            entry + " match-condition as-path-list rmap-match-condition"
            " frr-bgp-route-map:list-name ASP",
            entry + " set-action frr-ospf-route-map:metric-type rmap-set-action"
            " frr-ospf-route-map:metric-type type-1",
        ],
    )
    got = entries(policy(r1))[10]
    assert sorted(c["condition"] for c in got["match-condition"]) == [
        "frr-bgp-route-map:as-path-list",
        "ipv4-prefix-list",
    ], got
    assert [c["action"] for c in got["set-action"]] == [
        "frr-ospf-route-map:metric-type"
    ], got

    configure(r1, ["delete " + entry + " match-condition as-path-list"])
    got = entries(policy(r1))[10]
    assert [c["condition"] for c in got["match-condition"]] == ["ipv4-prefix-list"], got
    assert len(got["set-action"]) == 1, got
    clear(r1)


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
