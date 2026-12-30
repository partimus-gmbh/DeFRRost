#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
cli-engine: the CLI engines an interactive vtysh session may use, the
first one the engine it starts in. It is model-driven configuration
(/configure cli cli-engine), so it is set in the MD-CLI and committed, and
applies to the sessions that start afterwards.

Every value is tried on a terminal: unset (both engines, the legacy CLI
first), [legacy-cli md-cli], [md-cli legacy-cli], [md-cli] and
[legacy-cli]: where a session starts, which of //, /!legacy-cli and
/!md-cli it may use. A session keeps what it started with when the
setting changes. vtysh -c, piped input and loading a file are no
interactive sessions: they start in the legacy CLI and may use both
engines, whatever the setting. The setting is saved with write memory
and loaded at a restart like any model-driven configuration.
"""

import json
import os
import re

import pytest
from lib import topotest
from lib.md_cli import md_ok, terminal, vtysh_lines
from lib.mgmt_edit import datastore, rejections, vtysh_input_ends
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

NOT_MD = "% The MD-CLI is not allowed in this session, see cli-engine"
NOT_LEGACY = "% The legacy CLI is not allowed in this session, see cli-engine"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def engines(node):
    "cli-engine in running, [] when unset."
    data = datastore(node, "running", "/frr-cli:cli")
    return data.get("frr-cli:cli", {}).get("cli-engine", [])


def set_engines(node, values):
    "Commit cli-engine through the MD-CLI of a vtysh -c run, None unsets it."
    if values is None:
        line = "delete /configure cli cli-engine" if engines(node) else "pwd"
    else:
        line = "/configure cli cli-engine [%s]" % " ".join(values)
    md_ok(node, ["edit-config exclusive", line, "commit", "quit-config"])
    assert engines(node) == (values or [])


def session(node):
    """A terminal session: where it starts, and what /!md-cli, //,
    /!legacy-cli, // do from there."""
    res = terminal(
        node,
        [
            {"send": "/!md-cli"},
            {"send": "pwd"},
            {"send": "//"},
            {"send": "/!legacy-cli"},
            {"send": "show version"},
            {"send": "//"},
        ],
    )
    return res


def starts_in_md(res):
    "The terminal's first prompt is the MD-CLI's."
    return "[/]\nadmin@r1# " in res[0] or "admin@r1# " in res[0].splitlines()[-1]


def check(values, start_md, legacy, md):
    """A session with cli-engine values starts in the MD-CLI or not, and may
    switch to each engine or not."""

    def run(tgen):
        r1 = tgen.gears["r1"]
        set_engines(r1, values)
        res = terminal(
            r1,
            [
                {"send": "pwd"},
                {"send": "/!md-cli"},
                {"send": "pwd"},
                {"send": "/!legacy-cli"},
                {"send": "show version"},
                {"send": "//"},
                {"send": "//show version"},
            ],
        )
        # pwd is a command of the MD-CLI only
        assert ("% Unknown command" not in res[0]) == start_md, res[0]
        assert (NOT_MD not in res[1]) == md, res[1]
        if md:
            assert "\n/\n" in res[2], res[2]
        assert (NOT_LEGACY not in res[3]) == legacy, res[3]
        assert "FRRouting" in res[4], res[4]
        # // switches only when both engines are allowed
        both = legacy and md
        assert ("not allowed in this session" not in res[5]) == both, res[5]
        assert ("not allowed in this session" not in res[6]) == both, res[6]

    return run


def test_unset(tgen):
    "Unset: the legacy CLI first, both allowed."
    check(None, start_md=False, legacy=True, md=True)(tgen)


def test_legacy_first(tgen):
    check(["legacy-cli", "md-cli"], start_md=False, legacy=True, md=True)(tgen)


def test_md_first(tgen):
    check(["md-cli", "legacy-cli"], start_md=True, legacy=True, md=True)(tgen)


def test_md_only(tgen):
    check(["md-cli"], start_md=True, legacy=False, md=True)(tgen)


def test_legacy_only(tgen):
    check(["legacy-cli"], start_md=False, legacy=True, md=False)(tgen)


def test_order_is_kept(tgen):
    "[a b] sets the list in that order, a single value adds one."
    r1 = tgen.gears["r1"]
    set_engines(r1, ["md-cli"])
    md_ok(
        r1,
        [
            "edit-config exclusive",
            "/configure cli cli-engine legacy-cli",
            "commit",
            "quit-config",
        ],
    )
    assert engines(r1) == ["md-cli", "legacy-cli"]
    set_engines(r1, ["legacy-cli", "md-cli"])


def test_inserted_engine(tgen):
    "The engine that insert puts first is the one a new session starts in."
    r1 = tgen.gears["r1"]
    line = "insert /configure cli cli-engine %s first"
    set_engines(r1, ["legacy-cli", "md-cli"])
    for first, other in (("md-cli", "legacy-cli"), ("legacy-cli", "md-cli")):
        md_ok(r1, ["edit-config exclusive", line % first, "commit", "quit-config"])
        assert engines(r1) == [first, other]
        out = terminal(r1, [{"send": "pwd"}])[0]
        assert ("% Unknown command" not in out) == (first == "md-cli"), out


def test_new_sessions_only(tgen):
    """A session keeps the engines it started with: the setting changes in
    another session and this one may still switch to the legacy CLI."""
    r1 = tgen.gears["r1"]
    set_engines(r1, None)
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {
                "shell": "vtysh -c '/!md-cli' -c 'edit-config exclusive'"
                " -c '/configure cli cli-engine [md-cli]' -c commit"
            },
            {"send": "/!legacy-cli"},
            {"send": "//"},
        ],
    )
    assert "%" not in res[1], res[1]
    assert "Now in the legacy CLI" in res[2], res[2]
    assert "Now in the MD-CLI" in res[3], res[3]
    assert engines(r1) == ["md-cli"]
    res = terminal(r1, [{"send": "/!legacy-cli"}])
    assert NOT_LEGACY in res[0], res[0]


def test_no_session(tgen):
    """vtysh -c and piped input start in the legacy CLI and may use both
    engines, whatever cli-engine says. A file load is legacy text (and a
    YANG section): it loads whatever cli-engine says, an engine switch in
    it is refused."""
    r1 = tgen.gears["r1"]
    set_engines(r1, ["md-cli"])
    status, out = vtysh_lines(
        r1,
        [
            "configure terminal",
            "affinity-map legacy bit-position 7",
            "end",
            "/!md-cli",
            "pwd",
            "/!legacy-cli",
        ],
    )
    assert status == 0 and not rejections(out), out
    running = r1.vtysh_cmd("show running-config")
    assert "affinity-map legacy bit-position 7" in running, running

    fname = topotest.get_file("no affinity-map legacy\n")
    try:
        r1.cmd_raises("chmod 0644 " + fname)
        status, out, err = r1.net.cmd_status("vtysh -f " + fname, warn=False)
        assert status == 0, out + err
    finally:
        os.unlink(fname)
    running = r1.vtysh_cmd("show running-config")
    assert "affinity-map legacy" not in running, running

    fname = topotest.get_file("/!md-cli\npwd\n")
    try:
        r1.cmd_raises("chmod 0644 " + fname)
        for args in ("-f", "-C -f"):
            status, out, err = r1.net.cmd_status(
                "vtysh %s %s" % (args, fname), warn=False
            )
            assert status != 0, "vtysh %s took an engine switch: %s" % (args, out + err)
            assert "/!md-cli" in out + err, out + err
    finally:
        os.unlink(fname)
    vtysh_input_ends(r1)


def test_discard_keeps_order(tgen):
    """discard of either member of an unchanged cli-engine changes nothing:
    the member keeps its place, compare shows no change and a commit leaves
    the order of running alone."""
    r1 = tgen.gears["r1"]
    set_engines(r1, ["md-cli", "legacy-cli"])
    for member in ("md-cli", "legacy-cli"):
        status, out = vtysh_lines(
            r1,
            [
                "/!md-cli",
                "edit-config exclusive",
                "discard /configure cli cli-engine %s" % member,
                "compare",
                "commit",
                "quit-config",
            ],
        )
        assert status == 0 and not rejections(out), out
        assert "cli-engine" not in out, "discard %s changed the list:\n%s" % (
            member,
            out,
        )
        assert engines(r1) == ["md-cli", "legacy-cli"], member
    set_engines(r1, None)


def test_discard_whole_list_restores_order(tgen):
    """discard of the whole cli-engine after a staged reorder puts running's
    order back: compare shows no change, scoped JSON shows running's order,
    and after a commit a new terminal still starts in the MD-CLI."""
    r1 = tgen.gears["r1"]
    set_engines(r1, ["md-cli", "legacy-cli"])
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "edit-config exclusive",
            "/configure cli cli-engine [legacy-cli md-cli]",
            "discard /configure cli cli-engine",
            "compare",
            "info json /configure cli cli-engine",
            "commit",
            "quit-config",
        ],
    )
    assert status == 0 and not rejections(out), out
    # compare prints a tree with braces, the JSON of info starts later
    start = out.rindex("{", 0, out.index('"frr-cli:cli"'))
    diff = [
        line
        for line in out[:start].splitlines()
        if line.startswith(("+", "-", "~")) and "cli-engine" in line
    ]
    assert not diff, "compare after discard shows a change:\n" + out
    data, _ = json.JSONDecoder().raw_decode(out[start:])
    assert data == {"frr-cli:cli": {"cli-engine": ["md-cli", "legacy-cli"]}}, out
    assert engines(r1) == ["md-cli", "legacy-cli"]
    res = terminal(r1, [{"send": "pwd"}])
    assert "\n/\n" in res[0], "a new terminal starts in the legacy CLI: " + res[0]
    set_engines(r1, None)


def test_reversed_engines(tgen):
    """cli-engine reversed in the candidate: scoped info in JSON and XML
    shows both members in the new order, compare shows a move (no member
    removed), and after the commit a new terminal starts in the legacy
    CLI."""
    r1 = tgen.gears["r1"]
    set_engines(r1, ["md-cli", "legacy-cli"])
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "edit-config exclusive",
            "/configure cli cli-engine [legacy-cli md-cli]",
            "info json /configure cli cli-engine",
            "info xml /configure cli cli-engine",
            "compare",
            "commit",
            "quit-config",
        ],
    )
    assert status == 0 and not rejections(out), out
    start = out.index("{")
    data, end = json.JSONDecoder().raw_decode(out[start:])
    assert data == {"frr-cli:cli": {"cli-engine": ["legacy-cli", "md-cli"]}}, out
    xml = out[start + end :]
    assert re.findall(r"<cli-engine>([^<]*)</cli-engine>", xml) == [
        "legacy-cli",
        "md-cli",
    ], xml
    diff = [
        line for line in out.splitlines() if "cli-engine" in line and "<" not in line
    ]
    diff = [line for line in diff if not line.lstrip().startswith(("info", '"'))]
    assert diff and not any(line.startswith("-") for line in diff), out
    assert any(line.startswith("~") and "moved" in line for line in diff), out
    assert engines(r1) == ["legacy-cli", "md-cli"]
    res = terminal(r1, [{"send": "pwd"}])
    assert "% Unknown command" in res[0], (
        "a new terminal starts in the MD-CLI: " + res[0]
    )
    set_engines(r1, None)


def test_refused_line_leaves_list(tgen):
    """A refused cli-engine line in global mode ([md-cli legacy-cli typo],
    the last value no engine) leaves the candidate's list as it was: unset,
    and populated in a defined order. A commit of an unrelated edit in the
    same session then leaves running's list as it was."""
    r1 = tgen.gears["r1"]
    show = "vtysh -c 'show mgmt datastore-contents candidate xpath /frr-cli:cli json'"
    value = "vtysh -c 'show mgmt datastore-contents running xpath %s json'" % (
        "/frr-test-config:frr-test-config/test-value"
    )
    for values in (None, ["legacy-cli", "md-cli"]):
        set_engines(r1, values)
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config global"},
                {"send": "/configure cli cli-engine [md-cli legacy-cli typo]"},
                {"shell": show},
                {"send": "/configure frr-test-config test-value unrelated"},
                {"send": "commit"},
                {"shell": value},
                {"send": "quit-config"},
            ],
        )
        assert "%" in res[2], "the line was taken: " + res[2]
        cand = json.loads(res[3] or "{}").get("frr-cli:cli", {}).get("cli-engine", [])
        assert cand == (values or []), "candidate after the refusal: " + res[3]
        assert "%" not in res[5], res[5]
        assert "unrelated" in res[6], "the unrelated edit is not committed: " + res[6]
        assert engines(r1) == (values or []), "running after the commit"
        md_ok(
            r1,
            [
                "edit-config exclusive",
                "delete /configure frr-test-config test-value",
                "commit",
                "quit-config",
            ],
        )
    set_engines(r1, None)


def test_saved_and_restored(tgen):
    "write memory keeps cli-engine in the YANG section, a restart loads it."
    r1 = tgen.gears["r1"]
    set_engines(r1, ["md-cli", "legacy-cli"])
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.stop()
    r1.start()
    _, result = topotest.run_and_expect(
        lambda: engines(r1), ["md-cli", "legacy-cli"], count=30, wait=1
    )
    assert result == ["md-cli", "legacy-cli"], result
    running = r1.vtysh_cmd("show running-config")
    assert "affinity-map base bit-position 1" in running, running
    res = terminal(r1, [{"send": "pwd"}])
    assert "\n/\n" in res[0], res[0]
    set_engines(r1, None)


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
