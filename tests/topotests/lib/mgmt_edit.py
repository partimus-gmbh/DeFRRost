# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Configuration through vtysh and mgmtd that a test can rely on: every
helper here fails the test when the configuration did not take, or when an
edit that must be refused was not, or changed something.

vtysh reports a rejected command as a '% ...' line and still exits 0, and
exits 1 without any such line when it reaches no daemon. A helper that
looks at neither lets a test go on with configuration it does not have.
The suites of the fork use these helpers and none of their own.

There is no helper that applies an edit and leaves the result to the
caller: an edit either must succeed (edit_ok()) or must be refused
(edit_refused()), and vtysh configuration either must succeed (config())
or must have its last command rejected and nothing else
(config_refused()), or must end in exactly the answer the test names
(config_answer(), for a command that fails without a '% ...' line, or
that succeeds with a note). To take a node
away that may not be there, use
edit_ok() with "remove", which mgmtd applies to an absent node too
("delete" fails on one).
"""

import json
import os

from lib import topotest


# The '% ...' lines that reject nothing, whole lines: mgmtd's note on a
# commit that changed nothing, and its warning on a change of the candidate
# without a lock (mgmtd/mgmt_vty_frontend.c). Any other '% ...' line fails
# the test, other warnings included.
NOTES = (
    "% Configuration applied with notes:",
    "% WARNING: changing candidate datastore without lock.",
)


# What mgmtd prints below the first of the NOTES.
NOTE_TEXTS = ("No changes found to be committed!",)


def rejections(out):
    """The lines of vtysh output that reject a command ('% Unknown
    command', '% Failed to edit configuration', ...): every '% ...' line
    that is not one of NOTES."""
    return [
        line
        for line in out.splitlines()
        if line.lstrip().startswith("%") and line.strip() not in NOTES
    ]


def vtysh_ok(node, what, status, out):
    """The vtysh run that was to succeed did: it exited 0 (a vtysh that
    reaches no daemon exits 1) and rejected no command."""
    bad = rejections(out)
    assert status == 0 and not bad, "%s: %s failed, vtysh exit %s, rejected %s\n%s" % (
        node.name,
        what,
        status,
        bad,
        out,
    )


def config(node, text):
    """Configure node through vtysh with text, from 'configure terminal'
    on. It must succeed, see vtysh_ok()."""
    fname = topotest.get_file(text)
    try:
        status, out, err = node.net.cmd_status("vtysh < %s" % fname, warn=False)
    finally:
        os.unlink(fname)
    vtysh_ok(node, "configuration", status, out + err)
    return out


def banner_length(lines):
    """How many of lines are the banner vtysh starts with, None when they
    do not start with it: FRR_DEFAULT_MOTD of lib/version.h.in, with the
    lines of lib/gitversion.pl in a build --with-pkg-git-version. lines
    are as vtysh printed them, without the empty ones."""
    if len(lines) < 2 or not lines[0].startswith("Hello, this is "):
        return None
    if not lines[1].startswith("Copyright "):
        return None
    if len(lines) < 3 or not lines[2].startswith("This is a git build of "):
        return 2
    if len(lines) < 5 or lines[3] != "Associated branch(es):":
        return None
    count = 4
    # the branches, each on a line that starts with a tab, at least one
    while count < len(lines) and lines[count].startswith("\t"):
        count += 1
    return count if count > 4 else None


def config_refused(node, steps, message):
    """Configure node through vtysh with the commands of steps, where
    vtysh must reject the last one with message (the whole '% ...' line)
    and do nothing else. A step is (mode, command), mode as the prompt
    shows it: "" at 'configure terminal', then "(config)",
    "(config-router)" and so on.

    The transcript must be exactly the banner, each step as
    '<node><mode># <command>', message, and the prompt of the last mode
    once, with nothing more and nothing less. So a command that ran in
    another mode, a second failure (a daemon can report one without a '%'
    while vtysh still exits 0) and a transcript that stops early all
    fail. What the rejected command must not have changed is for the
    caller to check."""
    fname = topotest.get_file("".join(command + "\n" for _, command in steps))
    try:
        status, out, err = node.net.cmd_status("vtysh < %s" % fname, warn=False)
    finally:
        os.unlink(fname)
    lines = [line.rstrip() for line in (out + err).splitlines() if line.strip()]
    banner = banner_length(lines)
    want = ["%s%s# %s" % (node.name, mode, command) for mode, command in steps]
    want += [message, "%s%s#" % (node.name, steps[-1][0])]
    assert (
        status == 0 and banner is not None and lines[banner:] == want
    ), "%s: vtysh exit %s, banner of %s lines, after it wanted\n%s\ngot\n%s" % (
        node.name,
        status,
        banner,
        "\n".join(want),
        out + err,
    )
    return out


def config_answer(node, text, status, lines):
    """Configure node through vtysh with text, one command per line and
    from 'configure terminal' on, where the last command is the one under
    test: vtysh must exit with status and print exactly lines (without
    empty lines and without the NOTES). vtysh exits 1 at a command a
    daemon fails (CMD_WARNING_CONFIG_FAILED, no match) and 0 after one
    that succeeds or only warns (CMD_WARNING), so the status tells a
    command that failed without any text from one that did nothing. What
    a failed command must not have changed is for the caller to check."""
    cmds = [line.strip() for line in text.splitlines() if line.strip()]
    assert not any("'" in cmd for cmd in cmds), cmds
    got, out, err = node.net.cmd_status(
        "vtysh " + " ".join("-c '%s'" % cmd for cmd in cmds), warn=False
    )
    said = [
        line.strip()
        for line in (out + err).splitlines()
        if line.strip() and line.strip() not in NOTES + NOTE_TEXTS
    ]
    assert got == status and said == list(
        lines
    ), "%s: vtysh exit %s and answer %s where exit %s and %s were due\n%s" % (
        node.name,
        got,
        said,
        status,
        list(lines),
        out + err,
    )
    return out


def _edit_status(node, op, xpath, data=None):
    """A mgmt edit with commit: vtysh's exit status and output. Not for a
    test: nothing is checked here."""
    xpath = xpath.replace("'", '"')
    cmd = "mgmt edit %s %s lock commit" % (op, xpath)
    if data is not None:
        cmd += " " + json.dumps(data, separators=(",", ":"))
    status, out, err = node.net.cmd_status(
        "vtysh -c 'conf term' -c '%s'" % cmd, warn=False
    )
    return status, out + err


def edit_ok(node, op, xpath, data=None):
    "Apply a mgmt edit and commit it: it must succeed. Returns the output."
    status, out = _edit_status(node, op, xpath, data)
    vtysh_ok(node, "mgmt edit %s %s" % (op, xpath), status, out)
    assert "error" not in out.lower(), out
    return out


def datastore(node, name, xpath):
    "The configuration below xpath in mgmtd's datastore name (running, candidate)."
    out = node.vtysh_cmd(
        "show mgmt datastore-contents %s xpath %s json" % (name, xpath)
    )
    return json.loads(out)


def edit_refused(node, op, xpath, data, message, root, unchanged=None):
    """A commit mgmtd must refuse with message. The running and the
    candidate configuration below root are as before the edit (mgmtd puts
    the candidate back itself), and unchanged(), the caller's check of
    what the configuration drives (its routes, say), passes."""
    before = {name: datastore(node, name, root) for name in ("running", "candidate")}
    out = _edit_status(node, op, xpath, data)[1]
    assert message in out, out
    for name, tree in before.items():
        after = datastore(node, name, root)
        assert after == tree, "the refused edit changed the %s config: %s -> %s" % (
            name,
            tree,
            after,
        )
    if unchanged:
        unchanged()
