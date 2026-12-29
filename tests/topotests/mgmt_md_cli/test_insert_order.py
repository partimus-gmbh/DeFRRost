#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
insert of the MD-CLI: an entry of a list the user orders, or a value of
such a leaf-list, goes first, last, before or after another one.

The lists of frr-test-config have one key, two keys and none (a leaf-list),
two of them are inside an entry of the first. Checked are the order in the
candidate, in running after the commit, in mgmtd_testc, which is a daemon
that subscribes to them, and after a restart from the saved file. compare
names each entry that moved, and only those. discard of one entry leaves it
where it is, discard of what holds the list brings the order back.

edit move does the same by xpath, for a program. rollback brings an older
order back. A file and lines that are typed or pasted give the order they
are written in, and data that says with an attribute where an entry goes is
refused.
"""

import json
import os

import pytest
from lib.md_cli import md, md_ok, terminal
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.base import Timeout
from munet.testing.util import readline, retry

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
BE_CLIENT = "/usr/lib/frr/mgmtd_testc"
TOP = "/configure frr-test-config"
ENTRY = TOP + " test-entry"
MODULE = "frr-test-config:frr-test-config"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


@retry(retry_timeout=30)
def client_connected(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "mgmtd-testc" in out else "mgmtd_testc is not connected"


@pytest.fixture(name="client")
def client_fixture(tgen):
    "A daemon that subscribes to frr-test-config and prints what it has."
    r1 = tgen.gears["r1"]
    p = r1.net.popen([BE_CLIENT, "--log=file:mgmtd-testc.log"])
    assert client_connected(r1) is None
    yield p
    p.kill()
    p.wait()


@pytest.fixture(autouse=True)
def entries(tgen):
    "Running has the entries a b c d, a has members and pairs."
    r1 = tgen.gears["r1"]
    lines = ["edit-config exclusive"]
    for name in "abcd":
        lines.append('%s "%s" value "value %s"' % (ENTRY, name, name))
    lines += [
        ENTRY + ' "a" member [m1 m2 m3]',
        ENTRY + ' "a" pair p 1',
        ENTRY + ' "a" pair p 2',
        ENTRY + ' "a" pair q 1',
        "exit all",
        "commit",
        "quit-config",
    ]
    md_ok(r1, lines)
    yield
    md_ok(r1, ["edit-config exclusive", "delete " + TOP, "commit", "quit-config"])


def tree(data):
    "The three orders in a JSON tree, and what each entry holds."
    top = data.get(MODULE) or data.get("frr-test-config") or data
    found = top.get("test-entry", [])
    first = [e for e in found if e["name"] == "a"]
    return {
        "entries": [e["name"] for e in found],
        "values": {e["name"]: e.get("value") for e in found},
        "members": first[0].get("member", []) if first else [],
        "pairs": [(p["name"], p["id"]) for p in first[0].get("pair", [])]
        if first
        else [],
    }


def stored(r1, datastore="running"):
    out = r1.vtysh_cmd(
        "show mgmt datastore-contents %s xpath /%s json" % (datastore, MODULE)
    )
    return tree(json.loads(out))


def candidate_after(r1, lines):
    "The output of the lines and the candidate they leave, which is dropped."
    steps = [{"send": "/!md-cli"}, {"send": "edit-config global"}]
    steps += [{"send": line} for line in lines]
    show = "vtysh -c 'show mgmt datastore-contents candidate xpath /%s json'" % MODULE
    steps.append({"shell": show})
    steps += [{"send": line} for line in ("exit all", "discard", "quit-config")]
    out = terminal(r1, steps)
    return out[2:-4], tree(json.loads(out[-4]))


def marked(out, mark="~"):
    "The lines of a compare with the mark, without it and the indentation."
    return [
        line[1:].strip() for line in out.splitlines() if line.startswith(mark + "   ")
    ]


MOVES = [
    ("first", "c", "first", "cabd"),
    ("last", "b", "last", "acdb"),
    ("before", "d", 'before "b"', "adbc"),
    ("after", "a", "after c", "bcad"),
    ("where it is", "b", 'before "c"', "abcd"),
]


@pytest.mark.parametrize("name,entry,place,want", MOVES, ids=[m[0] for m in MOVES])
def test_entry_of_a_list(tgen, name, entry, place, want):
    "Every form of insert, by an absolute path."
    r1 = tgen.gears["r1"]
    out, cand = candidate_after(r1, ['insert %s "%s" %s' % (ENTRY, entry, place)])
    assert "%" not in out[0], out[0]
    assert cand["entries"] == list(want), out[0]
    assert cand["values"] == {n: "value " + n for n in "abcd"}
    assert stored(r1)["entries"] == list("abcd"), "running changed without a commit"


def test_inner_lists_and_context(tgen):
    "A leaf-list, a list with two keys, and paths from the context."
    r1 = tgen.gears["r1"]
    out, cand = candidate_after(
        r1,
        [
            ENTRY + ' "a"',
            "insert member m3 before m1",
            "insert member m1 last",
            "insert pair q 1 before p 2",
            "insert last",
            "insert pair p 1 after p 2",
        ],
    )
    assert not [o for o in out if "%" in o], out
    assert cand["members"] == ["m3", "m2", "m1"]
    assert cand["pairs"] == [("q", 1), ("p", 2), ("p", 1)]
    assert cand["entries"] == list("bcda"), "insert last inside the entry a"


REFUSED = [
    ("no place", ENTRY + ' "a"', "first|last|before"),
    ("no such entry", ENTRY + ' "x" first', "is not set"),
    ("no such anchor", ENTRY + ' "a" after "x"', "is not set"),
    ("itself", ENTRY + ' "a" after "a"', "itself"),
    ("no anchor", ENTRY + ' "a" after', "first|last|before"),
    ("a key is missing", ENTRY + ' "a" pair p 1 after p', "first|last|before"),
    ("a word too much", ENTRY + ' "a" first "b"', "first|last|before"),
    ("a list the system orders", TOP + ' test-object "o" first', "not ordered"),
    ("a leaf", ENTRY + ' "a" value first', "not ordered"),
    ("the value is missing", ENTRY + ' "a" member', "one value"),
    ("two values", ENTRY + ' "a" member [m1 m2] last', "one value"),
]


@pytest.mark.parametrize("name,words,text", REFUSED, ids=[r[0] for r in REFUSED])
def test_refused(tgen, name, words, text):
    "A line that is refused says why and changes nothing."
    r1 = tgen.gears["r1"]
    before = stored(r1)
    out, cand = candidate_after(r1, ["insert " + words, "compare summary"])
    assert "%" in out[0] and text in out[0], out[0]
    assert "Added 0, deleted 0, modified 0" in out[1], out[1]
    assert cand == before


def test_refused_outside_a_configuration_mode(tgen):
    r1 = tgen.gears["r1"]
    out = md(r1, ["insert %s a first" % ENTRY])
    assert "% Not in a configuration mode" in out, out
    out = md(r1, ["edit-config read-only", "insert %s a first" % ENTRY])
    assert "read-only mode cannot change" in out, out


def test_completion(tgen):
    "? offers the places behind an entry, then the entries to count from."
    r1 = tgen.gears["r1"]
    steps = [{"send": "/!md-cli"}, {"send": "edit-config global"}]
    for words in (ENTRY + " a ", ENTRY + " a before ", ENTRY + " a member m1 after "):
        steps.append({"send": "insert " + words + "?", "end": "", "until": words})
        steps.append({"send": "\x15pwd"})
    steps.append({"send": "quit-config"})
    out = terminal(r1, steps)
    offered = [
        [line.split()[0] for line in text.splitlines() if line.startswith("  ")]
        for text in (out[2], out[4], out[6])
    ]
    assert {"first", "last", "before", "after"} <= set(offered[0]), out[2]
    assert offered[1] == ["a", "b", "c", "d"], out[4]
    assert offered[2] == ["m1", "m2", "m3"], out[6]


def test_values_the_schema_gives(tgen):
    """A leaf-list nobody set has the schema's values: insert refuses them,
    so ? does not offer them. Set, they are offered."""
    r1 = tgen.gears["r1"]
    ranking = ENTRY + " a ranking "
    ask = [
        {"send": "insert " + ranking + "?", "end": "", "until": "ranking "},
        {"send": "\x15pwd"},
        {"send": "insert " + ranking + "one before ?", "end": "", "until": "before "},
        {"send": "\x15pwd"},
    ]
    out = terminal(
        r1,
        [{"send": "/!md-cli"}, {"send": "edit-config global"}]
        + [{"send": "insert " + ranking + "one last"}]
        + ask
        + [{"send": ranking + "[two one]"}]
        + ask
        + [{"send": "discard"}, {"send": "quit-config"}],
    )
    assert "% one is not set" in out[2], out[2]
    offered = [
        [line.split()[0] for line in text.splitlines() if line.startswith("  ")]
        for text in (out[3], out[5], out[8], out[10])
    ]
    assert offered[0] == [] and offered[1] == [], out[3] + out[5]
    assert offered[2] == offered[3] == ["two", "one"], out[8] + out[10]


def test_compare_swap(tgen):
    """compare shows the fewest steps to the new order, not what was typed:
    of a swap it names the entry that is before the other now."""
    r1 = tgen.gears["r1"]
    for words in ("a after b", "b first", "b before a"):
        out, cand = candidate_after(r1, ["insert %s %s" % (ENTRY, words), "compare"])
        assert cand["entries"] == list("bacd"), words
        assert marked(out[1]) == ['test-entry "b" (moved first)'], out[1]


def test_compare_names_what_moved(tgen):
    "One line for each entry that moved, none for those it passed."
    r1 = tgen.gears["r1"]
    out, _ = candidate_after(
        r1,
        [
            "insert %s a last" % ENTRY,
            "compare",
            "compare flat",
            "compare summary",
            "insert %s a member m1 last" % ENTRY,
            "insert %s a pair q 1 first" % ENTRY,
            "compare",
            "compare summary",
        ],
    )
    assert marked(out[1]) == ['test-entry "a" (moved after "d")'], out[1]
    assert not marked(out[1], "+") and not marked(out[1], "-"), out[1]
    assert 'test-entry "b"' not in out[1], out[1]
    assert marked(out[2]) == ['frr-test-config test-entry "a" (moved after "d")'], out[
        2
    ]
    assert "Added 0, deleted 0, modified 1" in out[3], out[3]
    assert marked(out[6]) == [
        'test-entry "a" (moved after "d")',
        "member m1 (moved after m3)",
        'pair "q" 1 (moved first)',
    ], out[6]
    assert "Added 0, deleted 0, modified 3" in out[7], out[7]


def test_compare_with_added_and_deleted_entries(tgen):
    "The place of a new entry that is not at the end, and a move beside it."
    r1 = tgen.gears["r1"]
    out, cand = candidate_after(
        r1,
        [
            ENTRY + ' "n" value new',
            "exit all",
            ENTRY + ' "z" value end',
            "exit all",
            "insert %s n before b" % ENTRY,
            "delete %s c" % ENTRY,
            "insert %s d first" % ENTRY,
            ENTRY + " b value other",
            "compare",
            "compare summary",
        ],
    )
    assert cand["entries"] == ["d", "a", "n", "b", "z"]
    assert marked(out[8]) == ['test-entry "d" (moved first)'], out[8]
    added = marked(out[8], "+")
    assert 'test-entry "n" (placed after "a")' in added, out[8]
    assert not [a for a in added if '"z" (placed' in a], out[8]
    assert "value other" in added, out[8]
    # n and z with a value each, c with its value, the move and b's value
    assert "Added 4, deleted 2, modified 2" in out[9], out[9]


def test_discard(tgen):
    """discard of an entry brings its content back and leaves its place,
    discard of a leaf-list and of what holds a list the order too."""
    r1 = tgen.gears["r1"]
    moved = [
        "insert %s a last" % ENTRY,
        ENTRY + " a value other",
        "insert %s a member m3 first" % ENTRY,
    ]
    _, cand = candidate_after(r1, moved + ["discard %s a member" % ENTRY])
    assert cand["members"] == ["m1", "m2", "m3"]
    assert cand["values"]["a"] == "other"
    assert cand["entries"] == list("bcda")
    _, cand = candidate_after(r1, moved + ["discard %s a" % ENTRY])
    assert cand["values"]["a"] == "value a"
    assert cand["members"] == ["m1", "m2", "m3"]
    assert cand["entries"] == list("bcda"), "discard of an entry moved it"
    out, cand = candidate_after(r1, moved + ["discard " + TOP, "compare summary"])
    assert cand == stored(r1)
    assert "Added 0, deleted 0, modified 0" in out[-1], out[-1]


def applied(p, timeout=30):
    "What the daemon has after its next transaction, None when none comes."
    to = Timeout(timeout)
    while not to.is_expired():
        line = readline(p.stdout, timeout=to.remaining())
        if not line:
            break
        if line.startswith("#APPLIED="):
            return tree(json.loads(line[len("#APPLIED=") :]))
    return None


def test_commit_reaches_the_daemon(tgen, client):
    "A commit of moves alone, then of moves with an added and a deleted entry."
    r1 = tgen.gears["r1"]
    begin = applied(client)
    assert begin and begin["entries"] == list("abcd"), begin
    for lines, want in (
        (
            [
                "insert %s d first" % ENTRY,
                "insert %s a member m1 last" % ENTRY,
                "insert %s a pair q 1 first" % ENTRY,
            ],
            {
                "entries": list("dabc"),
                "members": ["m2", "m3", "m1"],
                "pairs": [("q", 1), ("p", 1), ("p", 2)],
            },
        ),
        (
            [
                ENTRY + ' "n" value "value n"',
                "exit all",
                "insert %s n after d" % ENTRY,
                "delete %s b" % ENTRY,
                "insert %s a last" % ENTRY,
                "insert %s a before c" % ENTRY,
            ],
            {"entries": list("dnac")},
        ),
    ):
        md_ok(r1, ["edit-config exclusive"] + lines + ["commit", "quit-config"])
        for where, got in (("running", stored(r1)), ("daemon", applied(client))):
            assert got, "nothing reached the " + where
            for key, value in want.items():
                assert got[key] == value, "%s of %s" % (key, where)
            assert got["values"] == {n: "value " + n for n in want["entries"]}, where


A = "/%s/test-entry[name='a']" % MODULE


def entry_xpath(name):
    return "/%s/test-entry[name='%s']" % (MODULE, name)


EDIT_MOVES = [
    (name, entry, place, want)
    for name, entry, place, want in (
        ("first", "c", "first", "cabd"),
        ("last", "b", "last", "acdb"),
        ("before", "d", "before " + entry_xpath("b"), "adbc"),
        ("after", "a", "after " + entry_xpath("c"), "bcad"),
        ("where it is", "b", "before " + entry_xpath("c"), "abcd"),
    )
]


@pytest.mark.parametrize(
    "name,entry,place,want", EDIT_MOVES, ids=[m[0] for m in EDIT_MOVES]
)
def test_edit_move(tgen, name, entry, place, want):
    "Every form of edit move, and the commit of it."
    r1 = tgen.gears["r1"]
    line = "edit move %s %s" % (entry_xpath(entry), place)
    out, cand = candidate_after(r1, [line])
    assert "%" not in out[0], out[0]
    assert cand["entries"] == list(want), out[0]
    assert stored(r1)["entries"] == list("abcd"), "running changed without a commit"
    md_ok(r1, ["edit-config exclusive", line, "commit", "quit-config"])
    assert stored(r1) == cand


def test_edit_move_inside_an_entry(tgen):
    "A value of a leaf-list and an entry with two keys."
    r1 = tgen.gears["r1"]
    out, cand = candidate_after(
        r1,
        [
            "edit move %s/member[.='m3'] before %s/member[.='m1']" % (A, A),
            "edit move %s/pair[name='q'][id='1'] first" % A,
            "edit move %s/pair[name='p'][id='1'] after %s/pair[name='p'][id='2']"
            % (A, A),
        ],
    )
    assert not [o for o in out if "%" in o], out
    assert cand["members"] == ["m3", "m1", "m2"]
    assert cand["pairs"] == [("q", 1), ("p", 2), ("p", 1)]


NOT_ORDERED = "is no entry of a list the user orders"
EDIT_REFUSED = [
    ("no place", A, "first|last|before"),
    ("another word", A + " top", "first|last|before"),
    ("no anchor", A + " before", "first|last|before"),
    ("a word too much", A + " first " + A, "first|last|before"),
    ("data", A + ' first {"x":1}', "first|last|before"),
    ("no such entry", entry_xpath("x") + " first", "is not set"),
    ("no such anchor", A + " after " + entry_xpath("x"), "is not set"),
    ("itself", A + " after " + A, "itself"),
    ("a list without its key", "/%s/test-entry first" % MODULE, NOT_ORDERED),
    ("a leaf", A + "/value first", NOT_ORDERED),
    ("a container", "/%s first" % MODULE, NOT_ORDERED),
    ("no such node", A + "/no-such-node first", NOT_ORDERED),
    (
        "an anchor in another list",
        A + "/member[.='m1'] after " + A + "/pair[name='p'][id='1']",
        "one list",
    ),
    (
        "a value that only the schema gives",
        A + "/ranking[.='one'] last",
        "is not set",
    ),
    (
        "a legacy module",
        "/frr-interface:lib/interface[name='r1-eth0'] first",
        "is not model-driven",
    ),
]


@pytest.mark.parametrize(
    "name,words,text", EDIT_REFUSED, ids=[r[0] for r in EDIT_REFUSED]
)
def test_edit_move_refused(tgen, name, words, text):
    "An edit move that is refused says why and changes nothing."
    r1 = tgen.gears["r1"]
    before = stored(r1)
    out, cand = candidate_after(r1, ["edit move " + words, "compare summary"])
    assert "%" in out[0] and text in out[0], out[0]
    assert "Added 0, deleted 0, modified 0" in out[1], out[1]
    assert cand == before


def test_edit_move_outside_a_configuration_mode(tgen):
    r1 = tgen.gears["r1"]
    out = md(r1, ["edit move %s first" % A])
    assert "% Not in a configuration mode" in out, out
    out = md(r1, ["edit-config read-only", "edit move %s first" % A])
    assert "read-only mode cannot change" in out, out


@pytest.mark.parametrize("how", ["merge", "replace"])
def test_place_in_the_data_is_refused(tgen, how):
    """RFC 7950's insert as an attribute of the data of an edit and of a
    file: refused by name, nothing changes. An edit takes a place by edit
    move alone."""
    r1 = tgen.gears["r1"]
    before = stored(r1)
    data = {
        MODULE: {"test-entry": [{"@": {"yang:insert": "first"}, "name": "c"}]},
    }
    text = json.dumps(data, separators=(",", ":"))
    path = "/tmp/insert-order.json"
    write_daemon_file(r1, path, text)
    for line in ("edit %s /%s %s" % (how, MODULE, text), "load %s %s" % (how, path)):
        out, cand = candidate_after(r1, [line])
        assert "yang:insert" in out[0] and "is not configuration" in out[0], out[0]
        assert cand == before, line


def test_rollback_brings_the_order_back(tgen):
    "The commit before a move is in slot 1: rollback and a commit undo the move."
    r1 = tgen.gears["r1"]
    before = stored(r1)
    moves = [
        "insert %s d first" % ENTRY,
        "insert %s a member m1 last" % ENTRY,
        "insert %s a pair q 1 first" % ENTRY,
    ]
    md_ok(r1, ["edit-config exclusive"] + moves + ["commit", "quit-config"])
    assert stored(r1)["entries"] == list("dabc")
    out = md_ok(
        r1, ["edit-config exclusive", "rollback 1", "compare", "commit", "quit-config"]
    )
    assert marked(out), "compare shows no move:\n" + out
    assert stored(r1) == before


def test_the_order_of_a_file_and_of_lines(tgen):
    """load replace and pasted lines give the order they are written in, load
    merge leaves the entries that are there in their places."""
    r1 = tgen.gears["r1"]
    entries = [{"name": n, "value": "value " + n} for n in "dbca"]
    path = "/tmp/insert-order.json"
    write_daemon_file(r1, path, json.dumps({MODULE: {"test-entry": entries}}))
    for how, want in (("merge", "abcd"), ("replace", "dbca")):
        out, cand = candidate_after(r1, ["load %s %s" % (how, path)])
        assert "%" not in out[0], out[0]
        assert cand["entries"] == list(want), how
    pasted = ["delete " + TOP]
    pasted += ['%s "%s" value "value %s"' % (ENTRY, n, n) for n in "cadb"]
    _, cand = candidate_after(r1, pasted)
    assert cand["entries"] == list("cadb")


def test_saved_order(tgen):
    "write memory keeps the order, a restart loads it."
    r1 = tgen.gears["r1"]
    md_ok(
        r1,
        ["edit-config exclusive", "insert %s c first" % ENTRY, "commit", "quit-config"],
    )
    want = stored(r1)
    assert want["entries"] == list("cabd")
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.stop()
    r1.start()
    assert stored(r1) == want
