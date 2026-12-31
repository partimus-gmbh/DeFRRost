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

Edits of the model-driven modules go through the MD-CLI's edit command
in an exclusive session of their own, committed at once.

There is no helper that applies an edit and leaves the result to the
caller: an edit either must succeed (edit_ok(), or edits_ok() for several
edits in one commit) or must be refused (edit_refused(), or edits_refused()
for several), and vtysh configuration either must succeed (config())
or must have its last command rejected and nothing else
(config_refused()). The exact bytes and the result code of a daemon's
answer are for lib/vty_recorder.py. To take a node
away that may not be there, use
edit_ok() with "remove", which mgmtd applies to an absent node too
("delete" fails on one).

native_edit_ok() and native_edit_refused() send one edit through
mgmtd's native frontend (lib/fe_client.py), committed at once. An edit of
the root "/" changes the modules of every engine in one commit: a
route-map, its lists and the BGP binding that names the map, say, which
no front end of vtysh puts into one commit. native_edit_result() is the
one exception to the rule above: it is for a library helper that returns
a refusal to its caller as the JSON helpers do (lib/policy_statements.py),
never for a test.

backend_init_held() holds up the configuration mgmtd sends a backend
that connects, for a test of what a daemon does before it has it.
"""

import contextlib
import json
import os
import re
import shlex
import subprocess

from lib import topotest
from lib.vrf_types import joined, typed
from munet.testing.util import retry


# The '% ...' lines that reject nothing, whole lines: mgmtd's note on a
# commit that changed nothing, and its warning on a change of the candidate
# without a lock (mgmtd/mgmt_vty_frontend.c). Any other '% ...' line fails
# the test, other warnings included.
NOTES = (
    "% Configuration applied with notes:",
    "% WARNING: changing candidate datastore without lock.",
)


# How long a client of mgmtd (vtysh, fe_client.py) may take: one that
# waits on a mgmtd that is gone fails the test instead of hanging it.
CLIENT_LIMIT = 120
CLIENT_TIMED_OUT = 124


def _client(node, cmd, limit=CLIENT_LIMIT):
    """Run cmd, a client of node's mgmtd, within limit seconds: its exit
    status and output."""
    status, out, err = node.net.cmd_status(
        "timeout -k 10 %d %s" % (limit, cmd), warn=False
    )
    assert status not in (
        CLIENT_TIMED_OUT,
        128 + 9,
    ), "%s: no answer from mgmtd within %d s: %s\n%s" % (
        node.name,
        limit,
        cmd,
        out + err,
    )
    return status, out + err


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


def vtysh_input_ends(node):
    """vtysh with input from /dev/null, a file or a pipe runs it and exits at
    its end, a last line without a newline included."""
    node.cmd_raises("printf 'show version\\nshow version' > /tmp/two-lines")
    for cmd in (
        "vtysh < /dev/null",
        "vtysh < /tmp/two-lines",
        "cat /tmp/two-lines | vtysh",
    ):
        status, out, err = node.net.cmd_status("timeout 30 " + cmd, warn=False)
        assert status == 0, "%s: exit %s (124: still running after 30 s)\n%s" % (
            cmd,
            status,
            out + err,
        )
        if "two-lines" in cmd:
            assert out.count("FRRouting 1") == 2, out


def _config(node, text, limit=CLIENT_LIMIT):
    "Run vtysh on node with text as its input: its exit status and output."
    fname = topotest.get_file(text)
    try:
        return _client(node, "vtysh < %s" % fname, limit)
    finally:
        os.unlink(fname)


def config(node, text):
    """Configure node through vtysh with text, from 'configure terminal'
    on. It must succeed, see vtysh_ok()."""
    status, out = _config(node, text)
    vtysh_ok(node, "configuration", status, out)
    return out


def config_rejections(node, text):
    """Configure node through vtysh with text, from 'configure terminal'
    on, at a time mgmtd may refuse it: the lines that reject a command,
    [] if every command was taken. The caller judges them."""
    status, out = _config(node, text)
    assert status == 0, "%s: configuration failed, vtysh exit %s\n%s" % (
        node.name,
        status,
        out,
    )
    return rejections(out)


# What mgmtd answers an edit it refuses because running is locked or because
# mgmtd holds it itself: the configuration of its start, the first one of a
# backend. The answer goes on after these words, as with the holder.
RUNNING_BUSY = (
    "could not lock running DS",
    "held by mgmtd for the initial configuration of a backend",
)
# The line that ends every refused edit and gives no reason
EDIT_FAILED = "% Failed to apply configuration data."


def running_busy(text):
    "Whether text, what an edit printed, says that running was locked."
    return any(busy in text for busy in RUNNING_BUSY)


def only_running_busy(rejected):
    """Whether the lines of rejections() refuse an edit for nothing but a
    locked running, so that it may be tried again. False for no lines."""
    reasons = [line for line in rejected if line.strip() != EDIT_FAILED]
    return bool(reasons) and all(running_busy(line) for line in reasons)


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
        status, out = _client(node, "vtysh < %s" % fname)
    finally:
        os.unlink(fname)
    lines = [line.rstrip() for line in out.splitlines() if line.strip()]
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
        out,
    )
    return out


def vtysh_lines(node, lines):
    """Run lines in one vtysh: exit status and output. vtysh stops at a
    line that fails worse than with a warning (a refused commit, an unknown
    command)."""
    args = " ".join("-c '%s'" % line.replace("'", "'\\''") for line in lines)
    return _client(node, "vtysh " + args)


def vtysh_input(node, lines, limit=CLIENT_LIMIT):
    """Run lines in one vtysh as its standard input: exit status and output.
    No limit on the number of lines, unlike vtysh_lines(). vtysh goes on
    after a line that fails: check the output with rejections(). A large
    input may take vtysh longer than CLIENT_LIMIT: limit, in seconds."""
    return _config(node, "\n".join(lines) + "\n", limit)


def edits_input_ok(node, edits, limit=CLIENT_LIMIT):
    """edits_ok() for many edits: the session goes to vtysh as its input,
    each edit a line of its own. mgmtd takes one line of at most 8 KiB, so
    each edit stays small, and the commit is still one."""
    status, out = vtysh_input(node, _session(edits), limit)
    vtysh_ok(node, "%d edits" % len(edits), status, out)
    assert "error" not in out.lower(), "%s: edits failed\n%s" % (node.name, out)


def _edit_status(node, op, xpath, data=None):
    """An edit of the MD-CLI, committed in an exclusive session of its own:
    vtysh's exit status and output. Not for a test: nothing is checked
    here."""
    return vtysh_lines(node, _session([(op, xpath, data)]))


def _per_entry(op, xpath, data):
    """A merge or a replace names a list entry: none goes to the keyless
    path of the vrf list, and no document of the services carries the vrf
    list beside them. vrf_edits() makes the edits of such a document."""
    if op not in ("merge", "replace"):
        return
    assert xpath != VRF, "%s at %s: one edit per entry, vrf_edits()" % (op, xpath)
    assert not (
        xpath == SERVICES and isinstance(data, dict) and VRF_LIST in data
    ), "%s at %s with the vrf list: vrf_edits()" % (op, xpath)


def _session(edits):
    """The vtysh lines of one exclusive MD-CLI session that applies edits,
    a list of (op, xpath, data), and commits them in one commit."""
    lines = ["/!md-cli", "edit-config exclusive"]
    for op, xpath, data in edits:
        _per_entry(op, xpath, data)
        line = "edit %s %s" % (op, xpath)
        if data is not None:
            line += " " + json.dumps(data, separators=(",", ":"))
        lines.append(line)
    return lines + ["commit", "quit-config"]


def edit_ok(node, op, xpath, data=None):
    "Apply an edit in the MD-CLI and commit it: it must succeed. Returns the output."
    status, out = _edit_status(node, op, xpath, data)
    vtysh_ok(node, "edit %s %s" % (op, xpath), status, out)
    assert "error" not in out.lower(), out
    return out


def edits_ok(node, edits):
    """Apply edits, a list of (op, xpath, data) with data None for delete
    and remove, in one exclusive session of the MD-CLI and commit them in
    one commit: it must succeed. Returns the output. For a change that
    takes more than one edit and must reach the daemons whole (two lines of
    one vtysh call of a classic test, say)."""
    status, out = vtysh_lines(node, _session(edits))
    vtysh_ok(node, "edits %s" % [edit[:2] for edit in edits], status, out)
    assert "error" not in out.lower(), out
    return out


def _edits_result(node, edits):
    """Apply edits as edits_ok() does, for a library helper that reports a
    refusal as its return value: None when the commit succeeded, else the
    output."""
    status, out = vtysh_lines(node, _session(edits))
    if status != 0 or rejections(out) or "error" in out.lower():
        return out
    return None


def datastore(node, name, xpath):
    """The configuration below xpath in mgmtd's datastore name (running,
    candidate), {} where nothing is there: mgmtd shows that as (null)."""
    out = node.vtysh_cmd(
        "show mgmt datastore-contents %s xpath %s json" % (name, xpath)
    )
    if out.strip() in ("", "(null)"):
        return {}
    return json.loads(out)


VRF = "/frr-vrf:vrf"
VRF_LIST = "frr-vrf:vrf"


def vrf_xpath(vrf, path=""):
    "The xpath of the entry vrf of the root list frr-vrf:vrf, and of path below it."
    return "%s[name='%s']%s" % (VRF, vrf, path)


def vrf_entries(node, name="running"):
    "The entries of the root list frr-vrf:vrf in datastore name, [] for none."
    return datastore(node, name, VRF).get(VRF_LIST, [])


def vrf_entry(node, vrf, name="running"):
    "The entry vrf of frr-vrf:vrf in datastore name, {} where there is none."
    for entry in vrf_entries(node, name):
        if entry["name"] == vrf:
            return entry
    return {}


def typed_on(node, doc):
    """doc with each vrf entry typed as its content asks, joined to the
    type the entry has in node's running datastore."""
    kinds = {e["name"]: e.get("type") for e in vrf_entries(node)}
    return joined(doc, kinds)


def typed_merge(node, vrf, content):
    """The merge of content (children of a vrf entry, such as
    {"frr-bgp:bgp": ...}) into node's vrf entry vrf, typed as its content
    asks joined to the type the entry has."""
    doc = {VRF_LIST: [dict({"name": vrf}, **content)]}
    return ("merge", vrf_xpath(vrf), typed_on(node, doc))


def type_edits(vrf, content):
    """The merge of only the type that the vrf entry vrf with content asks,
    [] where it asks none: for an edit that replaces a part of the entry."""
    entry = typed({VRF_LIST: [dict({"name": vrf}, **content)]})[VRF_LIST][0]
    if "type" not in entry:
        return []
    return [
        ("merge", vrf_xpath(vrf), {VRF_LIST: [{"name": vrf, "type": entry["type"]}]})
    ]


SERVICES = "/frr-services:services"
SERVICES_TOP = "frr-services:services"


def vrf_edits(op, doc):
    """The edits that apply doc with op (merge, replace): one edit per entry
    of its root list frr-vrf:vrf at the entry's path, then one edit of its
    frr-services:services. A merge or a replace names a list entry, as a
    RESTCONF target does: mgmtd takes no document at the list's path
    without keys. doc holds the vrf list, the services or both, and
    nothing else."""
    assert op in ("merge", "replace"), "vrf_edits() of %r" % op
    other = set(doc) - {VRF_LIST, SERVICES_TOP}
    assert doc and not other, "vrf_edits(): no list or services, or %s" % other
    out = [
        (op, vrf_xpath(entry["name"]), {VRF_LIST: [entry]})
        for entry in doc.get(VRF_LIST, [])
    ]
    if SERVICES_TOP in doc:
        out.append((op, SERVICES, {SERVICES_TOP: doc[SERVICES_TOP]}))
    return out


def vrf_list_edits(old, new):
    """The edits that make the vrf list old (its entries) the list new:
    each entry that new lacks removed, each entry of new replaced whole. An
    edit at the list's path takes one entry, so the whole list is one edit
    per entry."""
    names = {entry["name"] for entry in new}
    out = [
        ("remove", vrf_xpath(entry["name"]), None)
        for entry in old
        if entry["name"] not in names
    ]
    for entry in new:
        out.append(("replace", vrf_xpath(entry["name"]), {VRF_LIST: [entry]}))
    return out


# The rejections of a command line by a parser, vtysh's own or a daemon's
# (vtysh/vtysh.c, lib/vty.c): the line never reached mgmtd's edit or commit.
# They echo the line, and with it any text the line holds.
PARSER_REJECTION = re.compile(
    r"^% (\[\w+\] )?(Unknown command|Ambiguous command|Command incomplete)\b"
    r"|^% There is no matched command"
)

# vtysh's own lines when it reaches no mgmtd (vtysh/vtysh_mdcli.c,
# vtysh/vtysh.c): mgmtd refused nothing
VTYSH_DIAGNOSTIC = re.compile(
    r"^% The MD-CLI is not available: mgmtd does not answer" r"|^% mgmtd is not running"
)


def refused(node, what, status, out, message):
    """The vtysh run of an edit session that was to be refused was: vtysh
    ran the session (exit 0, or 1 where the refused command was its last
    word), and its first rejected line is the refusal, an edit refused
    when the candidate took it or the commit refused, with message, which
    must not be empty, in its text (up to the next rejected line). A
    session that got no lock, or any other rejection first, is no refusal
    of the change, and neither is a line a parser rejected (PARSER_REJECTION)
    or one of vtysh's own when it reaches no mgmtd (VTYSH_DIAGNOSTIC):
    mgmtd never saw it."""
    assert message, "%s: the text of the refusal is needed" % what
    bad = rejections(out)
    assert status in (0, 1) and bad, "%s: %s was not refused, vtysh exit %s\n%s" % (
        node.name,
        what,
        status,
        out,
    )
    assert not PARSER_REJECTION.match(
        bad[0].lstrip()
    ), "%s: %s was rejected by a parser, not refused by mgmtd: %s\n%s" % (
        node.name,
        what,
        bad[0],
        out,
    )
    assert not any(
        VTYSH_DIAGNOSTIC.match(line.lstrip()) for line in bad
    ), "%s: %s: vtysh reached no mgmtd: %s\n%s" % (node.name, what, bad, out)
    start = out.index(bad[0])
    end = out.find(bad[1], start + len(bad[0])) if len(bad) > 1 else -1
    text = out[start:end] if end >= 0 else out[start:]
    assert message in text, "%s: %s refused, not with %r but with\n%s" % (
        node.name,
        what,
        message,
        out,
    )


def edit_refused(node, op, xpath, data, message, root, unchanged=None):
    """A commit mgmtd must refuse with message. The running and the
    candidate configuration below root are as before the edit (mgmtd puts
    the candidate back itself), and unchanged(), the caller's check of
    what the configuration drives (its routes, say), passes: it asserts by
    itself and returns None, or it answers True. False, or any other
    answer, fails the test."""
    edits_refused(node, [(op, xpath, data)], message, [root], unchanged)


def edits_refused(node, edits, message, roots, unchanged=None):
    """edit_refused() of edits, a list of (op, xpath, data) as for
    edits_ok(), in one commit: mgmtd must refuse it with message, the
    running and the candidate configuration below each of roots (a list
    of xpaths) are as before, and unchanged() passes as for
    edit_refused(). For a change that spans two modules (the BGP of a vrf
    entry and /frr-bgp:bgp, say), which no one edit holds. What a refusal
    is: refused()."""
    what = "edits %s" % [edit[:2] for edit in edits]
    assert message, "%s: the text of the refusal is needed" % what
    before = {
        (name, root): datastore(node, name, root)
        for name in ("running", "candidate")
        for root in roots
    }
    status, out = vtysh_lines(node, _session(edits))
    refused(node, what, status, out, message)
    for (name, root), tree in before.items():
        after = datastore(node, name, root)
        assert (
            after == tree
        ), "the refused edits changed the %s config of %s: %s -> %s" % (
            name,
            root,
            tree,
            after,
        )
    if unchanged:
        result = unchanged()
        assert result is None or result is True, (
            "the refused edits changed what the configuration drives: the check answered %r"
            % (result,)
        )


FE_CLIENT = os.path.join(os.path.dirname(os.path.realpath(__file__)), "fe_client.py")


def _native_edit(node, op, xpath, data, fmt="json"):
    """One native edit of running at xpath with data (a dict, or with fmt
    "xml" the XML text, None for remove and delete): fe_client's exit
    status and output."""
    _per_entry(op, xpath, data)
    cmd = "%s --edit %s %s --format %s" % (FE_CLIENT, op, shlex.quote(xpath), fmt)
    if data is not None:
        path = os.path.join(node.gearlogdir, "native-edit." + fmt)
        with open(path, "w", encoding="utf-8") as out:
            if fmt == "json":
                json.dump(data, out)
            else:
                out.write(data)
        cmd += " --data %s" % path
    return _client(node, cmd)


def native_edit_ok(node, op, xpath, data=None, fmt="json"):
    """A native edit of mgmtd's frontend at xpath, committed at once: it
    must succeed and change the configuration. Returns the output. data
    is as for _native_edit()."""
    status, out = _native_edit(node, op, xpath, data, fmt)
    assert (
        status == 0 and "CHANGED" in out.split()
    ), "%s: native edit %s %s failed, exit %s\n%s" % (
        node.name,
        op,
        xpath,
        status,
        out,
    )
    return out


def native_edit_result(node, op, xpath, data=None):
    """A native edit of mgmtd's frontend at xpath, committed at once, for
    a library helper that reports a refusal as its return value: the exit
    status (0 when mgmtd took it, changed or not) and the output."""
    return _native_edit(node, op, xpath, data)


def native_edit_refused(
    node, op, xpath, data, message, roots, unchanged=None, fmt="json"
):
    """A native edit that mgmtd must refuse with message in its text: the
    running and the candidate configuration below each of roots are as
    before, and unchanged() passes as for edit_refused(). data is as for
    _native_edit()."""
    what = "native edit %s %s" % (op, xpath)
    assert message, "%s: the text of the refusal is needed" % what
    before = {
        (name, root): datastore(node, name, root)
        for name in ("running", "candidate")
        for root in roots
    }
    status, out = _native_edit(node, op, xpath, data, fmt)
    assert status == 3 and "REFUSED" in out, "%s: %s was not refused, exit %s\n%s" % (
        node.name,
        what,
        status,
        out,
    )
    assert message in out, "%s: %s refused, not with %r but with\n%s" % (
        node.name,
        what,
        message,
        out,
    )
    for (name, root), tree in before.items():
        after = datastore(node, name, root)
        assert after == tree, "the refused %s changed the %s config of %s: %s -> %s" % (
            what,
            name,
            root,
            tree,
            after,
        )
    if unchanged:
        result = unchanged()
        assert result is None or result is True, (
            "the refused edit changed what the configuration drives: the check answered %r"
            % (result,)
        )


def config_loads_ok(node):
    """Every load of /etc/frr/frr.conf ("vtysh -f" or "-b") that the start of
    node's daemons ran since the last call exited 0, and there was one at
    least. Call it after the routers started and after every restart.
    The topotest library records the loads and fails none
    (lib/topotest.py, Router.config_loads)."""
    loads, node.net.config_loads = node.net.config_loads, []
    assert loads, "%s: no configuration load ran" % node.name
    failed = ["exit %s\n%s" % load for load in loads if load[0] != 0]
    assert not failed, "%s: a configuration load failed:\n%s" % (
        node.name,
        "\n".join(failed),
    )


def running_locked(node):
    "Whether the legacy CLI holds the lock on node's mgmtd running datastore."
    datastore = None
    for line in node.vtysh_cmd("show mgmt datastore all").splitlines():
        words = line.split()
        if words[:1] == ["DS:"]:
            datastore = words[1:2]
        elif datastore == ["running"] and words[:1] == ["Locked:"]:
            if "legacy-cli" in words:
                return words[1] == "True"
    return False


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_running_locked(node):
    return None if running_locked(node) else "running is not locked"


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_exited(popen):
    return None if popen.poll() is not None else "pid %d still runs" % popen.pid


@contextlib.contextmanager
def backend_init_held(node):
    """Hold up the init of every backend that connects to node's mgmtd
    meanwhile: it gets its configuration only after the block.

    A native session of mgmtd (fe_client.py --hold-lock running) holds the
    legacy CLI's lock of running until its input ends. The init of a
    backend needs running free of every session's lock and retries every
    50 ms, logging "Unable to lock DS:running for init config"
    (mgmtd/mgmt_txn_cfg.c, txn_init_hold(), mgmtd/mgmt_be_adapter.c,
    be_adapter_conn_init()). The model-driven parts stay free: native edits
    and MD-CLI commits of model-driven modules go on. The end of the input
    ends the session and releases the lock (mgmtd/mgmt_fe_adapter.c)."""
    holder = node.net.popen(
        [FE_CLIENT, "--hold-lock", "running"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        line = holder.stdout.readline().split()
        assert line[:1] == ["LOCKED"], "the barrier holds no lock: %s" % line
        assert _wait_running_locked(node) is None, "the barrier holds no lock"
        yield
    finally:
        holder.stdin.close()
        if _wait_exited(holder) is not None:
            holder.kill()


def config_subscribers(node):
    """The backend clients mgmtd sends the configuration of each xpath to:
    {xpath: set of client names}, from its xpath registry."""
    out = node.vtysh_cmd("show mgmt backend-yang-xpath-registry config")
    subscribers = {}
    for line in out.splitlines():
        if not line.startswith("config: "):
            continue
        _, xpath, names = (line.rstrip() + " ").split(": ", 2)
        subscribers.setdefault(xpath, set()).update(
            n.strip() for n in names.split("|") if n.strip()
        )
    return subscribers


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_lists_only_backend(node, daemon):
    """daemon is a backend of node's mgmtd for the access- and prefix-lists
    and for no route-map: it loads no route-map module."""
    subscribers = config_subscribers(node)
    lists = subscribers.get("/frr-filter:lib", set())
    policies = subscribers.get("/frr-policy:policy", set())
    if daemon in lists and daemon not in policies:
        return None
    return "%s: lists to %s, policies to %s" % (node.name, lists, policies)


def mgmtd_asan_reports(node):
    "The AddressSanitizer reports of node's mgmtd in its log directory, as text."
    import glob

    texts = []
    pattern = os.path.join(node.net.logdir, "%s.asan.mgmtd*" % node.name)
    for path in glob.glob(pattern):
        with open(path, encoding="utf-8", errors="replace") as report:
            texts.append(report.read())
    return "\n".join(texts)


def mgmtd_sound(node):
    "AddressSanitizer reported nothing of node's mgmtd, and mgmtd runs."
    reports = mgmtd_asan_reports(node)
    assert not reports, "AddressSanitizer on mgmtd:\n%s" % reports[:4000]
    assert "mgmtd" not in node.daemons_not_running(), "mgmtd does not run"


def lock_holder(node, datastore, engine="legacy-cli"):
    """The holder of the lock of engine on datastore in node's mgmtd: its
    session-id (0: mgmtd itself), None when it is free."""
    out = node.vtysh_cmd("show mgmt datastore %s" % datastore)
    for line in out.splitlines():
        m = re.search(r"Locked:\s+(\w+) Session-ID: (\d+) .*Engine: (\S+)", line)
        if m and m.group(3) == engine:
            return int(m.group(2)) if m.group(1) == "True" else None
    raise AssertionError("no lock of %s on %s:\n%s" % (engine, datastore, out))
