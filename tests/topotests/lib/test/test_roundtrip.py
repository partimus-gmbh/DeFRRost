#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The configuration round trip of a router (lib/roundtrip.py) without a
router: the comparison of two running datastores into XPaths, the result
of a router from the exit status and answer of the replace, the wait for
mgmtd's backends, the steps with a stand-in for the replace, the verdict of
a module and the report over several modules.
"""

import copy
import itertools
import json
import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import roundtrip as rt

# ------------------------------------------------------------------
# enabled
# ------------------------------------------------------------------


def test_enabled_by_option_or_environment():
    for option, value, want in itertools.product(
        (False, True),
        (None, "", "0", "no", "off", "false", "1", "yes", "on", "true", " YES "),
        (None,),
    ):
        env = {} if value is None else {rt.ENV_VAR: value}
        on_by_env = value is not None and value.strip().lower() in (
            "1",
            "yes",
            "on",
            "true",
        )
        assert rt.enabled(option, env) == (option or on_by_env), (option, value)


# ------------------------------------------------------------------
# xpath_diff
# ------------------------------------------------------------------


def test_equal_trees_have_no_difference():
    tree = {
        "frr-interface:lib": {
            "interface": [{"name": "eth0", "vrf": "default", "description": "x"}]
        }
    }
    assert rt.xpath_diff(tree, copy.deepcopy(tree)) == []
    assert rt.xpath_diff({}, {}) == []


def test_leaf_changed_added_removed():
    before = {"m:c": {"a": "1", "b": "2"}}
    after = {"m:c": {"a": "3", "c": "4"}}
    assert rt.xpath_diff(before, after) == [
        ("changed", "/m:c/a"),
        ("removed", "/m:c/b"),
        ("added", "/m:c/c"),
    ]


def test_container_against_leaf_is_changed():
    assert rt.xpath_diff({"m:c": {"a": {"x": 1}}}, {"m:c": {"a": 1}}) == [
        ("changed", "/m:c/a")
    ]


def test_container_removed_is_one_path():
    assert rt.xpath_diff({"m:c": {"a": {"x": 1, "y": 2}}}, {"m:c": {}}) == [
        ("removed", "/m:c/a")
    ]
    assert rt.xpath_diff({}, {"m:c": {"a": 1}}) == [("added", "/m:c")]


def test_list_entries_by_first_leaf():
    before = {"m:l": {"e": [{"name": "a", "v": "1"}, {"name": "b", "v": "1"}]}}
    after = {"m:l": {"e": [{"name": "b", "v": "2"}, {"name": "c", "v": "1"}]}}
    assert rt.xpath_diff(before, after) == [
        ("removed", "/m:l/e[name='a']"),
        ("changed", "/m:l/e[name='b']/v"),
        ("added", "/m:l/e[name='c']"),
    ]


def test_list_entries_need_two_keys():
    # the first leaf alone repeats: the entries are told apart by two
    before = {
        "m:l": {
            "e": [
                {"name": "a", "vrf": "x", "v": "1"},
                {"name": "a", "vrf": "y", "v": "1"},
            ]
        }
    }
    after = {
        "m:l": {
            "e": [
                {"name": "a", "vrf": "x", "v": "1"},
                {"name": "a", "vrf": "y", "v": "2"},
            ]
        }
    }
    assert rt.xpath_diff(before, after) == [
        ("changed", "/m:l/e[name='a'][vrf='y']/v"),
    ]


def test_list_whole_list_removed_is_one_path_per_entry():
    before = {"m:l": {"e": [{"name": "a"}, {"name": "b"}]}}
    assert rt.xpath_diff(before, {"m:l": {}}) == [
        ("removed", "/m:l/e[name='a']"),
        ("removed", "/m:l/e[name='b']"),
    ]


def test_list_entry_with_nested_list():
    before = {"m:l": {"e": [{"name": "a", "s": [{"id": 1, "v": True}]}]}}
    after = {"m:l": {"e": [{"name": "a", "s": [{"id": 1, "v": False}]}]}}
    assert rt.xpath_diff(before, after) == [("changed", "/m:l/e[name='a']/s[id='1']/v")]


def test_key_value_quoting():
    before = {"m:l": {"e": [{"name": "it's"}]}}
    assert rt.xpath_diff(before, {}) == [("removed", "/m:l")]
    assert rt.xpath_diff(before, {"m:l": {"e": []}}) == [
        ("removed", '/m:l/e[name="it\'s"]')
    ]


def test_leaf_list_values():
    before = {"m:c": {"ll": ["a", "b"]}}
    after = {"m:c": {"ll": ["b", "c"]}}
    assert rt.xpath_diff(before, after) == [
        ("removed", "/m:c/ll[.='a']"),
        ("added", "/m:c/ll[.='c']"),
    ]


def test_list_entries_without_a_leading_leaf_by_position():
    before = {"m:c": {"e": [{"s": {"x": 1}}, {"s": {"x": 2}}]}}
    after = {"m:c": {"e": [{"s": {"x": 1}}]}}
    assert rt.xpath_diff(before, after) == [("removed", "/m:c/e[2]")]


def tree_universe():
    """Every tree of a small schema: a leaf (absent, 1, 2), a list of
    entries a and b (each absent, v=1, v=2), a leaf-list over p and q."""
    trees = []
    for leaf, ea, eb, ll in itertools.product(
        (None, "1", "2"),
        (None, "1", "2"),
        (None, "1", "2"),
        ((), ("p",), ("q",), ("p", "q")),
    ):
        c = {}
        if leaf is not None:
            c["leaf"] = leaf
        entries = []
        if ea is not None:
            entries.append({"name": "a", "v": ea})
        if eb is not None:
            entries.append({"name": "b", "v": eb})
        if entries:
            c["e"] = entries
        if ll:
            c["ll"] = list(ll)
        trees.append({"m:c": c} if c else {})
    return trees


def test_every_pair_of_the_universe():
    swap = {"added": "removed", "removed": "added", "changed": "changed"}
    trees = tree_universe()
    assert len(trees) == 108
    pairs = 0
    for before, after in itertools.product(trees, trees):
        diff = rt.xpath_diff(before, after)
        pairs += 1
        assert (diff == []) == (before == after), (before, after, diff)
        assert len(set(diff)) == len(diff)
        assert diff == sorted(diff, key=lambda d: (d[1], d[0]))
        back = rt.xpath_diff(after, before)
        assert sorted((swap[k], p) for k, p in diff) == sorted(back)
        for kind, path in diff:
            assert kind in ("added", "removed", "changed")
            assert path.startswith("/m:c")
    assert pairs == 108 * 108


def test_schema_path_drops_predicates():
    assert rt.schema_path("/m:l/e[name='a'][vrf='y']/v") == "/m:l/e/v"
    assert rt.schema_path('/m:l/e[name="it\'s"]') == "/m:l/e"
    assert rt.schema_path("/m:l/e[name='a[1]']/s[2]") == "/m:l/e/s"
    assert rt.schema_path("/m:c/ll[.='a']") == "/m:c/ll"


def test_summarize_caps_paths():
    diffs = [("added", "/m:c/x%03d" % i) for i in range(73)]
    s = rt.summarize(diffs)
    assert s["count"] == 73
    assert len(s["paths"]) == rt.PATH_CAP == 50
    assert s["paths"][0] == "added /m:c/x000"
    assert rt.summarize([]) == {"count": 0, "paths": []}


# ------------------------------------------------------------------
# the result of a router
# ------------------------------------------------------------------

UNAVAILABLE_OUT = (
    "vtysh: unrecognized option '--load-mgmtd-replace'\n" "Usage : vtysh [OPTION...]\n"
)

ANSWERS = (
    "load-answer committed unchanged",
    "load-answer committed",
    "load-answer committed-with-problems names=bgpd",
    "load-answer committed-with-problems unchanged line=4",
    "load-answer refused reason=validation line=3",
    "load-answer busy holder=vty",
    "% the load of /x waits: mgmtd is held by vty\nload-answer committed unchanged",
    "% a line that says unchanged\n",
    "",
    UNAVAILABLE_OUT,
)

# What each answer of ANSWERS tells of the replace: (kind, unchanged),
# kind None when the output has no line of mgmtd's answer.
ANSWER_READ = {
    ANSWERS[0]: ("committed", True),
    ANSWERS[1]: ("committed", False),
    ANSWERS[2]: ("committed-with-problems", False),
    ANSWERS[3]: ("committed-with-problems", True),
    ANSWERS[4]: ("refused", False),
    ANSWERS[5]: ("busy", False),
    ANSWERS[6]: ("committed", True),
    ANSWERS[7]: (None, False),
    ANSWERS[8]: (None, False),
    UNAVAILABLE_OUT: (None, False),
}


def test_read_answer():
    for out, read in ANSWER_READ.items():
        assert rt.read_answer(out) == read, out
    # the word only counts as the first word of its line
    assert rt.read_answer("x load-answer committed unchanged") == (None, False)
    assert rt.read_answer("  load-answer committed unchanged  \n") == (
        "committed",
        True,
    )


def test_answer_line():
    assert rt.answer_line("x\nload-answer committed unchanged\n% y\n") == (
        "load-answer committed unchanged"
    )
    assert rt.answer_line("first\n\nlast line\n\n") == "last line"
    assert rt.answer_line("") == ""


def test_every_status_answer_and_comparison():
    for status, out, equal in itertools.product(
        (0, 1, 2, 3, 4, 127), ANSWERS, (True, False, None)
    ):
        result = rt.decide(status, out, equal)
        kind, unchanged = ANSWER_READ[out]
        if "unrecognized option" in out:
            assert result == rt.UNAVAILABLE, (status, out, equal)
            continue
        assert (result == rt.RESULT_OK) == (
            status == 0 and kind == "committed" and unchanged and equal is True
        )
        if kind == "committed":
            committed = "committed, unchanged" if unchanged else "committed, changed"
        elif kind is None:
            committed = "committed, no answer line"
        else:
            committed = "committed, answer %s" % kind
        outcome = {
            0: committed,
            1: "refused",
            2: "committed with problems" + (", unchanged" if unchanged else ""),
            3: "unknown",
        }.get(status, "exit %d" % status)
        if result != rt.RESULT_OK:
            want = (
                outcome
                + {
                    True: ", equal",
                    False: ", running differs",
                    None: ", no running after",
                }[equal]
            )
            assert result == want, (status, out, equal)


# ------------------------------------------------------------------
# mgmtd's backends quiet
# ------------------------------------------------------------------


def status(*states):
    return json.dumps(
        {
            "adapters": [
                {"name": "d%d" % i, "initialConfig": s} for i, s in enumerate(states)
            ]
        }
    )


def test_parse_backend_status():
    for quiet in ("sent", "none", "not subscribed"):
        assert rt.parse_backend_status(status(quiet, "sent")) == (None, [])
    for busy in ("held", "not in sync", "sending"):
        assert rt.parse_backend_status(status("sent", busy)) == (None, [("d1", busy)])
    for bad in (
        "",
        "not json",
        "[]",
        "{}",
        '{"adapters": {}}',
        '{"adapters": [{"initialConfig": "sent"}]}',
        '{"adapters": [{"name": "x"}]}',
        '{"adapters": [{"name": "x", "initialConfig": "odd"}]}',
    ):
        error, waiting = rt.parse_backend_status(bad)
        assert error and waiting == [], bad


def test_startup_incomplete():
    def text(state, **kw):
        d = {"adapters": []}
        if state is not None:
            d["startupConfig"] = dict(state=state, **kw)
        return json.dumps(d)

    assert rt.startup_incomplete(text("complete")) is None
    assert rt.startup_incomplete(text(None)) is None
    assert rt.startup_incomplete("garbage") is None
    assert rt.startup_incomplete(text("load", secondsLeft=42)) == (
        "mgmtd's startup configuration is not complete: load, 42 s left"
    )
    assert rt.startup_incomplete(text("files")) == (
        "mgmtd's startup configuration is not complete: files"
    )


class Clock:
    def __init__(self):
        self.t = 100.0
        self.sleeps = 0

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps += 1
        self.t += s


def test_wait_quiet_every_sequence():
    """Every sequence of up to three answers before the backends are quiet:
    quiet at once, after waiting, or never within the bound."""
    answers = (status("held"), status("sending"), "garbage", status("sent"))
    for n in range(4):
        for seq in itertools.product(answers, repeat=n):
            polls = list(seq) + [status("sent", "none")]
            clock = Clock()
            it = iter(polls)
            reason = rt.wait_quiet(lambda: next(it), clock.now, clock.sleep)
            assert reason is None
            first_quiet = next(
                i
                for i, p in enumerate(polls)
                if p == status("sent") or p == status("sent", "none")
            )
            assert clock.sleeps == first_quiet


def test_wait_quiet_bounded():
    for poll, want in (
        (status("sent", "held"), "d1 (held)"),
        ("garbage", "no JSON"),
    ):
        clock = Clock()
        polls = []

        def p():
            polls.append(clock.now())
            return poll

        reason = rt.wait_quiet(p, clock.now, clock.sleep)
        assert reason.startswith("not quiet after 60 s: "), reason
        assert want in reason
        assert clock.now() - 100.0 >= rt.QUIET_BOUND
        assert clock.now() - 100.0 < rt.QUIET_BOUND + 1
        assert len(polls) == int(rt.QUIET_BOUND / rt.QUIET_INTERVAL) + 1


# ------------------------------------------------------------------
# a router's steps with a stand-in for the replace
# ------------------------------------------------------------------

RUNNING = {"m:c": {"leaf": "1", "e": [{"name": "a", "v": "1"}]}}


class FakeRouter:
    """The commands of the round trip inside a router: the backend status,
    mgmtd's running (JSON) and write terminal."""

    def __init__(self, quiet=True, write_status=0, running_text=None, startup=None):
        self.running = copy.deepcopy(RUNNING)
        self.quiet = quiet
        self.startup = startup
        self.write_status = write_status
        self.running_text = running_text
        self.files = {}
        self.cmds = []
        # leaves that hold their schema default: the trimmed copy drops them
        self.defaults = set()
        self.trim_status = 0
        self.written = "frr version x\nhostname r1\nend\n"

    def run(self, cmd):
        self.cmds.append(cmd)
        if "backend-adapter" in cmd:
            d = json.loads(status("sent" if self.quiet else "held"))
            if self.startup:
                d["startupConfig"] = {"state": self.startup}
            return 0, json.dumps(d), ""
        if "datastore-contents running" in cmd:
            if self.running_text is not None:
                return 0, self.running_text, ""
            return 0, json.dumps(self.running), ""
        if "with-defaults trim" in cmd:
            if self.trim_status:
                return self.trim_status, "% no data", ""
            trimmed = copy.deepcopy(self.running)
            for leaf in self.defaults:
                trimmed["m:c"].pop(leaf, None)
            return 0, json.dumps(trimmed), ""
        if "write terminal" in cmd:
            return self.write_status, self.written, ""
        raise AssertionError(cmd)

    def write_file(self, path, text):
        self.files[path] = text


def run_router(router, replace):
    clock = Clock()
    return rt.roundtrip_router(
        "r1",
        router.run,
        "/log/r1/roundtrip.conf",
        replace=replace,
        now=clock.now,
        sleep=clock.sleep,
        write_file=router.write_file,
    )


def test_router_every_status_and_answer():
    for st, out, change in itertools.product((0, 1, 2, 3), ANSWERS, (False, True)):
        router = FakeRouter()
        calls = []

        def replace(path):
            calls.append(path)
            if change:
                router.running["m:c"]["leaf"] = "2"
            return st, out

        rec = run_router(router, replace)
        assert calls == ["/log/r1/roundtrip.conf"]
        assert router.files == {
            "/log/r1/roundtrip.conf": "frr version x\nhostname r1\nend\n"
        }
        assert rec["router"] == "r1"
        assert rec["status"] == st
        assert rec["answer"] == rt.answer_line(out)
        assert rec["equal"] == (not change)
        assert rec["result"] == rt.decide(st, out, not change)
        if change:
            assert rec["count"] == 1 and rec["paths"] == ["changed /m:c/leaf"]
        else:
            assert rec["count"] == 0 and rec["paths"] == []


def test_replace_detail():
    out = "% line 3: unknown command: debug x\n\nload-answer refused reason=request\n"
    assert rt.replace_detail(1, out) == "% line 3: unknown command: debug x"
    assert rt.replace_detail(0, "load-answer committed unchanged\n") == ""
    assert rt.replace_detail(0, "% note\nload-answer committed\n") == ""
    assert rt.replace_detail(0, "% a\n% b\n") == "% a | % b"
    assert rt.replace_detail(2, "% a\nload-answer committed-with-problems\n") == "% a"
    long = rt.replace_detail(1, "x" * 5000)
    assert len(long) == rt.DETAIL_CAP and long.endswith("...")


def test_router_keeps_what_vtysh_said_of_a_refusal():
    router = FakeRouter()
    rec = run_router(
        router, lambda path: (1, "% line 2: bad\nload-answer refused reason=line")
    )
    assert rec["result"] == "refused, equal"
    assert rec["detail"] == "% line 2: bad"


def test_router_explicit_default_dropped_is_listed():
    # the file set dflt to its default; the written file has no line for
    # it, the replace drops the explicit leaf: values are equal
    router = FakeRouter()
    router.running["m:c"]["dflt"] = "10"
    router.defaults = {"dflt"}

    def replace(path):
        del router.running["m:c"]["dflt"]
        return 0, "load-answer committed"

    rec = run_router(router, replace)
    assert rec["result"] == rt.EXPLICIT_DEFAULTS
    assert rec["paths"] == ["removed /m:c/dflt"]
    assert rec["values_equal"] is True
    assert any("with-defaults trim" in c for c in router.cmds)
    # libyang takes no bare "/" as the path of all data
    assert "get-data /* " in rt.TRIMMED_CMD


def test_router_values_differ_beside_explicit_default():
    router = FakeRouter()
    router.running["m:c"]["dflt"] = "10"
    router.defaults = {"dflt"}

    def replace(path):
        del router.running["m:c"]["dflt"]
        router.running["m:c"]["leaf"] = "2"
        return 0, "load-answer committed"

    rec = run_router(router, replace)
    assert rec["result"] == "committed, changed, running differs"
    assert rec["values_equal"] is False
    assert sorted(rec["paths"]) == ["changed /m:c/leaf", "removed /m:c/dflt"]


def test_router_trimmed_copy_unreadable_decides_on_full_copy():
    router = FakeRouter()
    router.running["m:c"]["dflt"] = "10"
    router.trim_status = 1

    def replace(path):
        del router.running["m:c"]["dflt"]
        return 0, "load-answer committed"

    rec = run_router(router, replace)
    assert rec["result"] == "committed, changed, running differs"
    assert rec["values_equal"] is None


def test_decide_with_values_equal():
    for status, out, values_equal in itertools.product(
        (0, 1, 2, 3), ANSWERS, (True, False, None)
    ):
        kind, _ = ANSWER_READ[out]
        got = rt.decide(status, out, False, values_equal)
        if "unrecognized option" in out:
            assert got == rt.UNAVAILABLE
        elif status == 0 and kind == "committed" and values_equal:
            assert got == rt.EXPLICIT_DEFAULTS, (status, out)
        else:
            assert got == rt.decide(status, out, False), (status, out)
        # equal full copies never look at the trimmed ones
        assert rt.decide(status, out, True, values_equal) == rt.decide(
            status, out, True
        )


def test_without_empty_blocks():
    # an entry that holds its keys and nothing else goes, and with it what
    # held nothing but such entries
    tree = {
        "m:c": {"leaf": "1", "e": [{"name": "a"}, {"name": "b", "v": "1"}]},
        "m:only": {"e": [{"name": "a"}, {"name": "b"}]},
    }
    before = copy.deepcopy(tree)
    assert rt.without_empty_blocks(tree) == {
        "m:c": {"leaf": "1", "e": [{"name": "b", "v": "1"}]}
    }
    assert tree == before
    assert rt.without_empty_blocks({}) == {}
    assert rt.without_empty_blocks({"m:c": {"e": [{"name": "a"}]}}) == {}
    # both leaves are needed to tell the entries apart: both are keys
    two = {"m:c": {"e": [{"a": "1", "b": "1"}, {"a": "1", "b": "2"}]}}
    assert rt.without_empty_blocks(two) == {}
    # the first leaf tells them apart: the second may be a value
    one = {"m:c": {"e": [{"a": "1", "b": "1"}, {"a": "2", "b": "1"}]}}
    assert rt.without_empty_blocks(one) == one
    # an entry that holds nothing but an empty entry holds nothing
    nested = {"m:c": {"e": [{"name": "a", "sub": [{"id": "1"}]}], "leaf": "1"}}
    assert rt.without_empty_blocks(nested) == {"m:c": {"leaf": "1"}}
    # a container that is present and empty is a value, and so is a
    # value of a leaf-list
    for kept in (
        {"m:p": {}},
        {"m:c": {"e": [{"name": "a", "p": {}}]}},
        {"m:c": {"e": [{"name": "a", "ll": ["x"]}]}},
        {"m:c": {"ll": ["x", "y"]}},
        {"m:c": {"e": [{"sub": {"v": "1"}}, {"sub": {"v": "1"}}]}},
    ):
        assert rt.without_empty_blocks(kept) == kept, kept


def test_router_empty_block_dropped_is_listed():
    # the file had an entry with nothing in it; the written file has no
    # line for it and the replace removes the entry
    for with_default in (False, True):
        router = FakeRouter()
        router.running["m:c"]["e"].append({"name": "b"})
        if with_default:
            router.running["m:c"]["dflt"] = "10"
            router.defaults = {"dflt"}

        def replace(path):
            router.running["m:c"]["e"].pop()
            router.running["m:c"].pop("dflt", None)
            return 0, "load-answer committed"

        rec = run_router(router, replace)
        assert rec["result"] == rt.EMPTY_BLOCKS, with_default
        assert "removed /m:c/e[name='b']" in rec["paths"]
        assert rec["values_equal"] is False


def test_without_empty_blocks_keeps_model_driven_members():
    # a model-driven member is written as it is, key only entries too: it
    # is kept whole
    tree = {
        "frr-vrf:vrf": [{"name": "default"}, {"name": "red"}],
        "m:c": {"e": [{"name": "a"}]},
    }
    assert rt.without_empty_blocks(tree, keep={"frr-vrf:vrf"}) == {
        "frr-vrf:vrf": [{"name": "default"}, {"name": "red"}]
    }
    assert rt.without_empty_blocks(tree, keep={"m:other"}) == {}


def test_section_members():
    text = "hostname r1\n!\nyang-config json\n" + json.dumps(
        {"frr-vrf:vrf": [{"name": "default"}], "frr-services:services": {}}
    )
    assert rt.section_members(text) == {"frr-vrf:vrf", "frr-services:services"}
    for none in (
        "hostname r1\nend\n",
        "yang-config json\n",
        "yang-config json\n{nope",
        "yang-config json\n[1]",
    ):
        assert rt.section_members(none) == set(), none


def test_router_key_only_model_driven_entry_lost_is_a_difference():
    # the written file holds the key only entry in its section; a replace
    # that loses it changed running
    router = FakeRouter()
    router.running["frr-vrf:vrf"] = [{"name": "default"}, {"name": "red"}]
    router.running["m:c"]["e"].append({"name": "b"})
    router.written = "hostname r1\n!\nyang-config json\n" + json.dumps(
        {"frr-vrf:vrf": router.running["frr-vrf:vrf"]}
    )

    def replace(path):
        router.running["frr-vrf:vrf"].pop()
        router.running["m:c"]["e"].pop()
        return 0, "load-answer committed"

    rec = run_router(router, replace)
    assert rec["result"] == "committed, changed, running differs"
    assert "removed /frr-vrf:vrf[name='red']" in rec["paths"]


def test_router_empty_block_of_classic_member_beside_model_driven():
    # the same file loses only the classic member's key only entry
    router = FakeRouter()
    router.running["frr-vrf:vrf"] = [{"name": "default"}]
    router.running["m:c"]["e"].append({"name": "b"})
    router.written = "hostname r1\n!\nyang-config json\n" + json.dumps(
        {"frr-vrf:vrf": router.running["frr-vrf:vrf"]}
    )

    def replace(path):
        router.running["m:c"]["e"].pop()
        return 0, "load-answer committed"

    rec = run_router(router, replace)
    assert rec["result"] == rt.EMPTY_BLOCKS


def test_router_value_dropped_beside_empty_block():
    for change in ("entry", "leaf"):
        router = FakeRouter()
        router.running["m:c"]["e"].append({"name": "b"})

        def replace(path):
            router.running["m:c"]["e"].pop()
            if change == "entry":
                router.running["m:c"]["e"].pop()
            else:
                router.running["m:c"]["leaf"] = "2"
            return 0, "load-answer committed"

        rec = run_router(router, replace)
        assert rec["result"] == "committed, changed, running differs", change


def test_router_empty_block_needs_the_trimmed_copy():
    router = FakeRouter()
    router.running["m:c"]["e"].append({"name": "b"})
    router.trim_status = 1

    def replace(path):
        router.running["m:c"]["e"].pop()
        return 0, "load-answer committed"

    rec = run_router(router, replace)
    assert rec["result"] == "committed, changed, running differs"


def test_decide_with_blocks_equal():
    for status, out, values_equal, blocks_equal in itertools.product(
        (0, 1, 2, 3), ANSWERS, (True, False, None), (True, False, None)
    ):
        kind, _ = ANSWER_READ[out]
        got = rt.decide(status, out, False, values_equal, blocks_equal)
        committed = status == 0 and kind == "committed"
        if "unrecognized option" in out:
            assert got == rt.UNAVAILABLE
        elif committed and values_equal:
            assert got == rt.EXPLICIT_DEFAULTS, (status, out)
        elif committed and blocks_equal:
            assert got == rt.EMPTY_BLOCKS, (status, out)
        else:
            assert got == rt.decide(status, out, False), (status, out)
        assert rt.decide(status, out, True, values_equal, blocks_equal) == rt.decide(
            status, out, True
        )


def test_router_not_quiet_does_no_replace():
    router = FakeRouter(quiet=False)
    rec = run_router(router, lambda path: (_ for _ in ()).throw(AssertionError()))
    assert rec["result"] == "not quiet"
    assert "d0 (held)" in rec["detail"]
    assert rec["status"] is None and router.files == {}


def test_router_without_first_load_waits_for_nothing():
    for startup in ("load", "files"):
        router = FakeRouter(quiet=False, startup=startup)
        rec = run_router(router, lambda path: (_ for _ in ()).throw(AssertionError()))
        assert rec["result"] == rt.NO_FIRST_LOAD
        assert startup in rec["detail"]
        backend = [c for c in router.cmds if "backend-adapter" in c]
        assert len(backend) == 1 and len(router.cmds) == 1
    router = FakeRouter(startup="complete")
    rec = run_router(router, lambda path: (0, "load-answer committed unchanged"))
    assert rec["result"] == rt.RESULT_OK


def test_router_write_terminal_failed():
    router = FakeRouter(write_status=1)
    rec = run_router(router, lambda path: (_ for _ in ()).throw(AssertionError()))
    assert rec["result"] == "write terminal failed"
    assert rec["status"] is None


def test_router_running_unreadable():
    router = FakeRouter(running_text="% Unknown command")
    rec = run_router(router, lambda path: (_ for _ in ()).throw(AssertionError()))
    assert rec["result"] == "no running before"

    router = FakeRouter()

    def replace(path):
        router.running_text = ""
        return 0, "load-answer committed unchanged"

    rec = run_router(router, replace)
    assert rec["result"] == "committed, unchanged, no running after"
    assert rec["equal"] is None


def test_router_stand_in_raises():
    def replace(path):
        raise OSError("gone")

    rec = run_router(FakeRouter(), replace)
    assert rec["result"] == "error"
    assert "gone" in rec["detail"]


def test_router_default_replace_runs_vtysh():
    router = FakeRouter()
    clock = Clock()
    seen = []

    def run(cmd):
        if "--load-mgmtd-replace" in cmd:
            seen.append(cmd)
            return 2, UNAVAILABLE_OUT, ""
        return router.run(cmd)

    rec = rt.roundtrip_router(
        "r1",
        run,
        "/log/r1/roundtrip.conf",
        now=clock.now,
        sleep=clock.sleep,
        write_file=router.write_file,
    )
    assert seen == ["vtysh --load-mgmtd-replace -f /log/r1/roundtrip.conf"]
    assert rec["result"] == rt.UNAVAILABLE


# ------------------------------------------------------------------
# the verdict of a module and the report
# ------------------------------------------------------------------


def record(router, result, paths=()):
    return {
        "router": router,
        "result": result,
        "detail": "",
        "status": 0,
        "answer": "",
        "equal": not paths,
        "count": len(paths),
        "paths": list(paths),
    }


def test_module_verdict():
    assert rt.module_verdict([]) == (True, "config round trip: no router with mgmtd")
    ok, msg = rt.module_verdict(
        [record("r1", rt.RESULT_OK), record("r2", rt.RESULT_OK)]
    )
    assert ok and msg == "config round trip: 2 routers committed, unchanged, equal"
    ok, msg = rt.module_verdict(
        [
            record("r1", rt.RESULT_OK),
            record("r2", "committed, unchanged, running differs", ["added /m:c/x"]),
            record("r3", rt.UNAVAILABLE),
        ]
    )
    assert not ok
    lines = msg.splitlines()
    assert lines[0] == (
        "config round trip: 2 of 3 routers not committed, unchanged, equal"
    )
    assert "r2: committed, unchanged, running differs (1 paths)" in lines
    assert "    added /m:c/x" in lines
    assert "r3: the replace is not available" in lines


def test_module_verdict_lists_routers_without_first_load():
    # a module that holds its backends on purpose: its routers had no
    # first load when its first test ran; listed, not a failure
    nofl = dict(record("r2", rt.NO_FIRST_LOAD), detail="state load")
    ok, msg = rt.module_verdict([record("r1", rt.RESULT_OK), nofl])
    assert ok
    lines = msg.splitlines()
    assert lines[0] == (
        "config round trip: 1 routers committed, unchanged, equal, "
        "1 routers no first load"
    )
    assert "r2: no first load: state load" in lines
    ok, msg = rt.module_verdict([nofl])
    assert ok and msg.splitlines()[0] == (
        "config round trip: 0 routers committed, unchanged, equal, "
        "1 routers no first load"
    )
    ok, msg = rt.module_verdict([nofl, record("r3", rt.UNAVAILABLE)])
    assert not ok
    lines = msg.splitlines()
    assert lines[0] == (
        "config round trip: 1 of 2 routers not committed, unchanged, equal, "
        "1 routers no first load"
    )
    assert "r3: the replace is not available" in lines
    assert "r2: no first load: state load" in lines


def test_module_verdict_lists_explicit_defaults():
    ed = record("r2", rt.EXPLICIT_DEFAULTS, ["removed /m:c/dflt"])
    ok, msg = rt.module_verdict([record("r1", rt.RESULT_OK), ed])
    assert ok
    lines = msg.splitlines()
    assert lines[0] == (
        "config round trip: 1 routers committed, unchanged, equal, "
        "1 routers committed, values equal, explicit defaults differ"
    )
    assert "r2: committed, values equal, explicit defaults differ (1 paths)" in lines
    assert "    removed /m:c/dflt" in lines
    ok, msg = rt.module_verdict([ed, record("r3", rt.UNAVAILABLE)])
    assert not ok


def test_report_explicit_defaults_block():
    modules = [
        {
            "module": "s1/test_s1.py",
            "records": [
                record("r1", rt.EXPLICIT_DEFAULTS, ["removed /m:c/i[name='a']/d"]),
                record("r2", rt.EXPLICIT_DEFAULTS, ["removed /m:c/i[name='b']/d"]),
                record("r3", "committed, changed, running differs", ["added /m:x"]),
            ],
        }
    ]
    assert rt.distinct_paths(modules) == [("added /m:x", 1)]
    assert rt.distinct_paths(modules, rt.EXPLICIT_DEFAULTS) == [("removed /m:c/i/d", 2)]
    text = rt.format_report(modules).splitlines()
    i = text.index("distinct paths (schema place), routers:")
    j = text.index("paths that differ only in explicit defaults, routers:")
    assert i < j
    assert "     1  added /m:x" in text[i:j]
    assert "     2  removed /m:c/i/d" in text[j:]
    assert "     2  removed /m:c/i/d" not in text[i:j]


def test_module_verdict_lists_empty_blocks():
    eb = record("r2", rt.EMPTY_BLOCKS, ["removed /m:c/e[name='b']"])
    ok, msg = rt.module_verdict([record("r1", rt.RESULT_OK), eb])
    assert ok
    lines = msg.splitlines()
    assert lines[0] == (
        "config round trip: 1 routers committed, unchanged, equal, "
        "1 routers committed, values equal, empty blocks not written"
    )
    assert "r2: committed, values equal, empty blocks not written (1 paths)" in lines
    assert "    removed /m:c/e[name='b']" in lines
    ok, msg = rt.module_verdict([eb, record("r3", rt.UNAVAILABLE)])
    assert not ok


def test_report_empty_blocks_block():
    modules = [
        {
            "module": "s1/test_s1.py",
            "records": [
                record("r1", rt.EMPTY_BLOCKS, ["removed /m:c/e[name='a']"]),
                record("r2", rt.EMPTY_BLOCKS, ["removed /m:c/e[name='b']"]),
                record("r3", rt.EXPLICIT_DEFAULTS, ["removed /m:c/d"]),
                record("r4", "committed, changed, running differs", ["added /m:x"]),
            ],
        }
    ]
    assert rt.distinct_paths(modules) == [("added /m:x", 1)]
    assert rt.distinct_paths(modules, rt.EXPLICIT_DEFAULTS) == [("removed /m:c/d", 1)]
    assert rt.distinct_paths(modules, rt.EMPTY_BLOCKS) == [("removed /m:c/e", 2)]
    text = rt.format_report(modules).splitlines()
    i = text.index("paths that differ only in explicit defaults, routers:")
    j = text.index("empty blocks not written, routers:")
    assert i < j
    assert "     2  removed /m:c/e" in text[j:]
    assert "     2  removed /m:c/e" not in text[:j]
    assert "     1  removed /m:c/d" in text[i:j]


def test_report_rows_and_distinct_paths():
    modules = [
        {
            "module": "s1/test_s1.py",
            "records": [
                record("r1", rt.RESULT_OK),
                record(
                    "r2",
                    "committed, unchanged, running differs",
                    ["added /m:l/e[name='a']/v", "removed /m:c/x"],
                ),
            ],
        },
        {
            "module": "s2/test_s2.py",
            "records": [
                record(
                    "r1",
                    "committed, changed, running differs",
                    ["added /m:l/e[name='b']/v"],
                ),
            ],
        },
        {"module": "s3/test_s3.py", "records": [], "note": "no topology"},
    ]
    rows = rt.report_rows(modules)
    assert rows == [
        ("s1/test_s1.py", "r1", rt.RESULT_OK, []),
        (
            "s1/test_s1.py",
            "r2",
            "committed, unchanged, running differs",
            ["added /m:l/e[name='a']/v", "removed /m:c/x"],
        ),
        (
            "s2/test_s2.py",
            "r1",
            "committed, changed, running differs",
            ["added /m:l/e[name='b']/v"],
        ),
        ("s3/test_s3.py", "-", "no topology", []),
    ]
    assert rt.distinct_paths(modules) == [
        ("added /m:l/e/v", 2),
        ("removed /m:c/x", 1),
    ]
    text = rt.format_report(modules)
    assert "added /m:l/e/v" in text and "s3/test_s3.py" in text


def test_report_counts_a_router_once_per_path():
    modules = [
        {
            "module": "s1/test_s1.py",
            "records": [
                record(
                    "r1",
                    "x",
                    ["added /m:l/e[name='a']/v", "added /m:l/e[name='b']/v"],
                )
            ],
        }
    ]
    assert rt.distinct_paths(modules) == [("added /m:l/e/v", 1)]
