# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The inventory of the route-map clauses (lib/routemap_clauses.c): the cases
of the program, and the rows of each daemon against the registrations in
the daemon's sources. A daemon applies a clause when its route-map init
installs the rule (route_map_install_match/set) and, for a clause of
frr-route-map, registers the hook (route_map_<hook>_hook()). The program
gives the rows ("rows"), the sources give the registrations; per daemon
both sets are the same. bgpd is checked in its own process as well
(tests/bgpd/test_bgp_routemap_clauses.c), the other daemons have no test
library to run their init in.
"""

import os
import re
import subprocess

import pytest

import frrtest


class TestRoutemapClauses(frrtest.TestMultiOut):
    program = "./test_routemap_clauses"


CASES = [
    "augments: a process that loads frr-route-map has every module of its clauses",
    "mgmtd: a route-map clause without its operand is refused, with it taken",
    "mgmtd: taking away the operand of a clause, a node of an augment, is refused",
    "mgmtd: a prefix-list entry whose ge is below its prefix length is refused, "
    "a good one taken",
    "identity keys: a backend that does not apply frr-bgp-route-map takes an entry keyed by "
    "its identity",
    "identity keys: the same backend takes an entry keyed by an identity of frr-route-map",
    "identity keys: the same backend refuses an entry keyed by an identity no module has",
    "schema: every match and set identity of the six modules has exactly one row of its kind",
    "schema: every row is a match or set identity of its module",
    "operands: the operands of every row are the leaves of its case",
    "operands: alternatives are the cases of one choice, groups apart, "
    "no mandatory leaf optional",
    "operands: every row has a required operand, the lookup finds a missing one",
    "table: every row says its rule, daemons and the kind and type of what it names, "
    "a hook exactly in frr-route-map",
    "table: every lookup has a defined answer, none where no row or daemon is",
    "table: the event of every kind of object is the library's ADDED event of it",
    "ranks: every set row has a rank and an attribute, clear and add by its name",
    "ranks: the set rows have one total order, the rank, then the name of the identity",
    "shared rules: two pairs, ip next-hop of frr-route-map and bgpd, metric-type "
    "of ospfd and ospf6d",
    "contexts: every context names its daemon and the reader that applies its map",
    "contexts: matches everywhere their daemon is, sets where the context keeps them",
    "readers: every reader says who reads what, where, and what a missing object does",
    "processes: every process a filter backend, the route-map backends exactly the "
    "daemons of the rows",
    "when-case: a leafref and a must in a when-case of an identity-keyed list take an "
    "existing object of the type",
    "when-case: the leafref refuses a missing object",
    "when-case: the must refuses an object of the other type",
    "when-case: a leaf of a case whose when is false is refused",
    "when-case: the leaf of the case whose when holds is taken",
    "table: the checks of a daemon find its rows missing where no daemon ran its init",
    "mgmtd: an access-list and a prefix-list whose name holds a quote are refused",
    "mgmtd: two entries that differ in a value one of them has are taken, "
    "a duplicate refused",
    "mgmtd: a commit is checked on the lists it changes, a list it leaves alone is not",
    "mgmtd: taking a value away so that an entry repeats another is refused",
    "mgmtd: a deny entry with exit-policy next, a map calling itself and a goto back "
    "are refused",
    "mgmtd: an entry with a goto forward and a call of another map is taken",
    "mgmtd: a permit entry with exit-policy next that becomes a deny is refused",
    "mgmtd: maps that call each other in a circle are refused",
    "mgmtd: two maps that call the same one, and a map that is not there, are taken",
    "mgmtd: a chain of ten calls is taken, also where its last map calls one that is not there",
    "mgmtd: a chain of eleven calls is refused",
    "mgmtd: a circle of eleven maps and one of fourteen are refused",
    "mgmtd: two set clauses of one EVPN label field are refused in one entry, "
    "both and the field named",
    "mgmtd: a set clause that joins one of its EVPN label field is refused",
    "mgmtd: a set clause of an EVPN label field is taken alone",
    "mgmtd: the set clauses of different EVPN label fields are taken in one entry",
    "ranks: two set clauses that replace one attribute are refused in one entry, "
    "never meet or go by name",
    "mgmtd: a BGP list below /frr-filter:lib is refused, the message names bgp-policy",
]

for case in CASES:
    TestRoutemapClauses.okfail(case)


basedir = os.path.dirname(os.path.abspath(__file__))
srcdir = os.path.normpath(os.path.join(basedir, "..", ".."))
program = os.path.join(basedir, "test_routemap_clauses")

# the files of each daemon's route-map init and rules
DAEMON_SOURCES = {
    "bgpd": ["bgpd/bgp_routemap.c", "bgpd/bgp_rpki.c"],
    "zebra": ["zebra/zebra_routemap.c"],
    "ospfd": ["ospfd/ospf_routemap.c"],
    "ospf6d": ["ospf6d/ospf6_asbr.c"],
    "isisd": ["isisd/isis_routemap.c"],
    "fabricd": ["isisd/isis_routemap.c"],
    "pimd": ["pimd/pim_routemap.c"],
    "pim6d": ["pimd/pim_routemap.c"],
}

RE_DEFINE = re.compile(r'#define\s+(\w+)\s+"([^"]*)"')
RE_RULE_CMD = re.compile(r'route_map_rule_cmd\s+(\w+)\s*=\s*\{\s*(?:"([^"]*)"|(\w+))')
RE_INSTALL = re.compile(r"route_map_install_(match|set)\s*\(\s*&(\w+)\s*\)")
RE_HOOK = re.compile(r"\broute_map_((?:match|set)_\w+?)_hook\s*\(\s*(\w+)")


def registrations(files):
    """The (kind, rule) pairs the files install and the hooks they register."""
    installed = set()
    hooks = set()
    for name in files:
        with open(os.path.join(srcdir, name), encoding="utf-8") as f:
            text = f.read()
        defines = dict(RE_DEFINE.findall(text))
        cmds = {}
        for m in RE_RULE_CMD.finditer(text):
            cmds[m.group(1)] = (
                m.group(2) if m.group(2) is not None else defines.get(m.group(3))
            )
        for m in RE_INSTALL.finditer(text):
            assert cmds.get(m.group(2)), "{}: no rule text of {}".format(
                name, m.group(2)
            )
            installed.add((m.group(1), cmds[m.group(2)]))
        for m in RE_HOOK.finditer(text):
            if m.group(2) != "NULL":
                hooks.add(m.group(1))
    return installed, hooks


def program_lines():
    """The lines the program prints with "rows", split at the tabs."""
    proc = subprocess.run(
        [frrtest.binpath(program), "rows"], stdout=subprocess.PIPE, check=True
    )
    return [line.split("\t") for line in proc.stdout.decode("utf-8").splitlines()]


def table_rows():
    """The rows of the table, as the program prints them."""
    rows = []
    for fields in program_lines():
        if fields[0] != "row":
            continue
        rows.append(
            {
                "clause": "{}:{}".format(fields[1], fields[2]),
                "kind": fields[3],
                "rule": fields[4],
                "daemons": set(d for d in fields[5].split(",") if d),
                "hook": fields[6],
            }
        )
    assert rows, "the program printed no rows"
    return rows


@pytest.mark.parametrize("daemon", sorted(DAEMON_SOURCES))
def test_rows_against_sources(daemon):
    installed, hooks = registrations(DAEMON_SOURCES[daemon])
    rows = [r for r in table_rows() if daemon in r["daemons"]]
    want_installed = set((r["kind"], r["rule"]) for r in rows)
    want_hooks = set(r["hook"] for r in rows if r["hook"] != "-")

    assert (
        installed == want_installed
    ), "{}: rules installed and no row's: {}; rows whose rule is not installed: {}".format(
        daemon,
        sorted(installed - want_installed),
        sorted(want_installed - installed),
    )
    assert hooks == want_hooks, (
        "{}: hooks registered for no row of the daemon: {}; "
        "rows whose hook is not registered: {}".format(
            daemon, sorted(hooks - want_hooks), sorted(want_hooks - hooks)
        )
    )


RE_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)


def source_text(name):
    """The text of a source file without its comments."""
    with open(os.path.join(srcdir, name), encoding="utf-8") as f:
        return RE_COMMENT.sub("", f.read())


@pytest.mark.parametrize("kind", ["reader", "context"])
def test_places_against_sources(kind):
    """Every reader and every context names a function its file defines."""
    wrong = []
    for fields in program_lines():
        if fields[0] != kind:
            continue
        name, function = fields[1], fields[2]
        defined = re.compile(
            r"^[A-Za-z_][^;(]*\b" + re.escape(function) + r"\s*\(", re.M
        )
        if not defined.search(source_text(name)):
            wrong.append("{} {}".format(name, function))
    assert not wrong, "{}s whose function the file does not define: {}".format(
        kind, wrong
    )


def test_processes_against_sources():
    """What each process loads and inits today is what its sources do."""
    wrong = []
    for fields in program_lines():
        if fields[0] != "process":
            continue
        name, today, files = (
            fields[1],
            set(f for f in fields[2].split(",") if f),
            fields[3],
        )
        text = "".join(source_text(f) for f in files.split())
        found = set()
        if re.search(r"\baccess_list_init(_new)?\s*\(", text):
            found.add("lists")
        if re.search(r"&frr_filter_info\b", text):
            found.add("filter-info")
        if re.search(r"&frr_route_map_info\b", text):
            found.add("rmap-info")
        if found != today:
            wrong.append(
                "{}: table {}, sources {}".format(name, sorted(today), sorted(found))
            )
    assert not wrong, "processes whose sources say otherwise: {}".format(wrong)


def test_pimd_prefix_list_matches_pass_list_event():
    """
    The prefix-list matches of frr-pim-route-map register their list under
    its event. Fails until pimd/pim_routemap.c passes the event in.
    """
    text = source_text("pimd/pim_routemap.c")
    assert "RMAP_EVENT_PLIST_ADDED" in text and "RMAP_EVENT_PLIST_DELETED" in text, (
        "pimd/pim_routemap.c passes no prefix-list event: a change of the list "
        "does not reach the maps that name it"
    )
