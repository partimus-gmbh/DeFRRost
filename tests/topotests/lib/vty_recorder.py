#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a daemon answers to a command and what the command changes, taken
from the daemon itself and kept byte for byte.

The recorder is a client of the daemon's vty socket (the one vtysh uses,
/var/run/frr/<daemon>.vty in the router's namespaces). Per command the
daemon sends its output and a 4-byte end marker whose last byte is the
result code (`header[3] = ret` in lib/vty.c). A reply is kept as these two
values: the output bytes as they came, whitespace and final newline
included, and the code. vtysh shows neither exactly: it prints the bytes
of several daemons in a row and exits 0 after CMD_SUCCESS and CMD_WARNING
alike.

A row is one command under test in a session of its own:

- its setup commands (enable, configure terminal, the context), each with
  its own reply. The command under test runs only after every setup
  command returned CMD_SUCCESS,
- the reply of the command,
- every change of the daemon's running configuration. The configuration
  is read through a second session, as a tree, at three moments: after the
  setup succeeded, after the command returned and after the daemon ended
  the session of the command. The row holds the three edit scripts
  (config_tree(), tree_delta()): from the observation before the row (the
  start of the table or the end of the row before) to the one after the
  setup, from there to the one after the command, and from there to the
  one after the session ended. Each is compared, so a change that is still
  there at one of the three observations shows, whichever command or
  session end made it. A change made and undone between two observations
  does not show.

What a row does not see: anything that is not in the daemon's running
configuration. A message to zebra, a hook into the routing code and state
that the configuration does not print change no snapshot.

A table is a list of rows from a known start: the file of a table holds
the configuration tree at the start and every row. Record mode (pytest
option --vty-record) writes the file into the log directory of the test.
Compare mode reads the file next to the test and never writes it. An
expectation is recorded from a build, it is not typed.

Run as a program with `serve`, this file is the socket client inside the
router's namespaces (see run_steps()). With `replay` or `delta` it
compares a reply or a pair of configuration snapshots given on the command
line with a row of a table, without a daemon.
"""

import collections
import difflib
import json
import os
import shlex
import socket
import sys

CMD_SUCCESS = 0
CMD_WARNING = 1
CMD_ERR_NO_MATCH = 2
CMD_ERR_AMBIGUOUS = 3
CMD_ERR_INCOMPLETE = 4
CMD_WARNING_CONFIG_FAILED = 13

# lib/command.h
CODE_NAMES = {
    0: "CMD_SUCCESS",
    1: "CMD_WARNING",
    2: "CMD_ERR_NO_MATCH",
    3: "CMD_ERR_AMBIGUOUS",
    4: "CMD_ERR_INCOMPLETE",
    5: "CMD_ERR_EXEED_ARGC_MAX",
    6: "CMD_ERR_NOTHING_TODO",
    10: "CMD_SUCCESS_DAEMON",
    11: "CMD_ERR_NO_FILE",
    12: "CMD_SUSPEND",
    13: "CMD_WARNING_CONFIG_FAILED",
    14: "CMD_NOT_MY_INSTANCE",
    15: "CMD_NO_LEVEL_UP",
    16: "CMD_ERR_NO_DAEMON",
}

VTY_DIR = "/var/run/frr"

SHOW = "show running-config"

# Seconds a daemon has for one reply or for ending a session.
TIMEOUT = 60

# The code of a step whose session ends right after its line was sent,
# without its reply (serve()).
LOST = "lost"

# The changes of the configuration a row holds, in their order in time.
CHANGES = [
    ("setup_delta", "configuration change during the setup"),
    ("delta", "configuration change"),
    ("close_delta", "configuration change at the end of the session"),
]

Reply = collections.namedtuple("Reply", "output code")


class WireError(Exception):
    "The bytes on the socket are not one reply."


def code_name(code):
    "A result code as lib/command.h names it."
    return "%s (%d)" % (CODE_NAMES.get(code, "unknown"), code)


def read_reply(recv):
    """One reply of a daemon from recv(size), which returns the next bytes
    of the session and b"" at its end: the output up to the end marker,
    untouched, and the result code of the marker. The output of a daemon is
    text and holds no NUL, so the first NUL starts the marker (three NUL
    and the code), wherever the reads cut it. A daemon answers one command
    at a time: bytes behind the marker are an error."""
    buf = b""
    while True:
        end = buf.find(b"\0")
        if end >= 0 and len(buf) >= end + 4:
            break
        data = recv(4096)
        if not data:
            raise WireError("the session ended inside a reply: %r" % buf)
        buf += data
    if buf[end : end + 3] != b"\0\0\0":
        raise WireError("no end marker behind the output: %r" % buf)
    if len(buf) != end + 4:
        raise WireError("bytes behind the end marker: %r" % buf)
    return Reply(buf[:end], buf[end + 3])


class Session:
    "One vty session of a daemon over a connected socket."

    def __init__(self, sock):
        self.sock = sock

    @classmethod
    def connect(cls, daemon):
        "A new session of daemon, from inside the router's namespaces."
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        sock.connect(os.path.join(VTY_DIR, daemon + ".vty"))
        return cls(sock)

    def run(self, line):
        "Send one command line as vtysh does, return the daemon's Reply."
        self.sock.sendall(line.encode("latin-1") + b"\0")
        return read_reply(self.sock.recv)

    def abandon(self, line):
        """Send one command line and close the socket at once, without its
        reply: the client is lost while the daemon works on the command."""
        try:
            self.sock.sendall(line.encode("latin-1") + b"\0")
        finally:
            self.sock.close()

    def close(self):
        """End the session and return when the daemon has ended it too. The
        daemon reads the end of the input, leaves the configuration mode
        and then closes its side (vty_close() in lib/vty.c), which is the
        end of the input here. A daemon runs its sessions in one thread, so
        what it answers after this return it answers after the end of the
        session."""
        try:
            self.sock.shutdown(socket.SHUT_WR)
            rest = self.sock.recv(4096)
        finally:
            self.sock.close()
        if rest:
            raise WireError("bytes after the end of the session: %r" % rest)


def text(output):
    "Output bytes as the string a table file holds, one character per byte."
    return output.decode("latin-1")


def serve(steps):
    """Run steps and return the replies as [output, code]. A step is
    [session, daemon, line] or [session, daemon, line, code]: a session is
    opened at its first step, and a step with a code ends the run when
    the daemon returns another one (its reply is the last one returned).
    A step whose line is None ends its session (Session.close()) and has
    None as its reply. A step whose code is LOST sends its line and closes
    its session without the reply (Session.abandon()), its reply is None.
    The sessions still open end with the run."""
    sessions = {}
    replies = []
    try:
        for step in steps:
            name, daemon, line = step[:3]
            if line is None:
                sessions.pop(name).close()
                replies.append(None)
                continue
            if name not in sessions:
                sessions[name] = Session.connect(daemon)
            if len(step) > 3 and step[3] == LOST:
                sessions.pop(name).abandon(line)
                replies.append(None)
                continue
            reply = sessions[name].run(line)
            replies.append([text(reply.output), reply.code])
            if len(step) > 3 and reply.code != step[3]:
                break
    finally:
        for session in sessions.values():
            session.close()
    return replies


def run_steps(node, steps):
    """serve(steps) inside the namespaces of the router node: the Replies."""
    status, out, err = node.net.cmd_status(
        "python3 %s serve %s"
        % (shlex.quote(os.path.abspath(__file__)), shlex.quote(json.dumps(steps))),
        warn=False,
    )
    if status != 0:
        raise AssertionError(
            "%s: the socket client failed (%s): %s%s"
            % (
                node.name,
                status,
                out,
                err,
            )
        )
    return [
        Reply(reply[0].encode("latin-1"), reply[1]) if reply else None
        for reply in json.loads(out)
    ]


def config_tree(output):
    """The running configuration a daemon printed (the output bytes of
    `show running-config`) as a list of [path, line] in the order of the
    output: path is the list of the lines a line is nested in, by its
    indentation, and line is the line without its indentation, trailing
    whitespace kept. The separators ("!" and empty lines) are no
    configuration and are left out. The list keeps every line as often as
    it is there and where it is, so the same line in another address
    family, a doubled line and two lines that exchanged places are all
    another tree. The line of the version depends on the build and is
    left out here, in the one place every observation passes: the start
    of a table, its snapshots and the positions of its changes are all
    taken from this same tree."""
    entries = []
    stack = []
    for raw in text(output).split("\n"):
        if raw.strip() in ("", "!"):
            continue
        depth = len(raw) - len(raw.lstrip(" "))
        while stack and stack[-1][0] >= depth:
            stack.pop()
        entries.append([[line for _, line in stack], raw[depth:]])
        stack.append((depth, raw[depth:]))
    return entries


def tree_delta(before, after):
    """The edit script that turns the tree before into the tree after: a
    list of {"at", "removed", "added"}, where the entries removed stood
    from index at of before on and the entries added stand in their place.
    Together with before it gives after exactly, so two deltas of the
    same before are equal only for the same after: an extra line, a line
    in another stanza, a second copy and a moved line all show."""
    key = [json.dumps(entry) for entry in before], [json.dumps(e) for e in after]
    matcher = difflib.SequenceMatcher(None, key[0], key[1], autojunk=False)
    return [
        {"at": i1, "removed": before[i1:i2], "added": after[j1:j2]}
        for tag, i1, i2, j1, j2 in matcher.get_opcodes()
        if tag != "equal"
    ]


def apply_delta(tree, delta):
    """The tree after the edit script delta (see tree_delta()). Each change
    stands at a position of this tree (the end included, where it appends)
    behind the change before it, and the entries it removes stand there, or
    the script is not one of this tree."""
    behind = 0
    for edit in delta:
        at, removed = edit["at"], edit["removed"]
        # a slice takes any number: a position outside would append or count
        # from the end without a word
        if type(at) is not int or not behind <= at <= len(tree):
            raise ValueError(
                "the change at %r is not behind the one before it (%d) inside "
                "the %d entries of the tree" % (at, behind, len(tree))
            )
        if tree[at : at + len(removed)] != removed:
            raise ValueError(
                "the change at %d removes %s, the tree has %s there"
                % (at, json.dumps(removed), json.dumps(tree[at : at + len(removed)]))
            )
        behind = at + len(removed)
    after = list(tree)
    for edit in reversed(delta):
        at = edit["at"]
        after[at : at + len(edit["removed"])] = edit["added"]
    return after


def rebuild(table):
    """The configuration tree after the last row of a table, from its
    saved start and the saved changes of its rows alone. A table whose
    changes do not fit its start is refused with the number of the row."""
    tree = table["start"]
    for number, row in enumerate(table["rows"]):
        for key, _ in CHANGES:
            try:
                tree = apply_delta(tree, row.get(key, []))
            except ValueError as error:
                raise ValueError("row %d, %s: %s" % (number, key, error)) from error
    return tree


def reply_row(line, reply):
    "A command line with its Reply, as a table file holds it."
    return {"line": line, "output": text(reply.output), "code": reply.code}


def reply_differences(what, want, got):
    "What differs between the expected and the observed reply of a command."
    if "output" not in got:
        return ["%s did not run: the setup failed before it" % what]
    bad = []
    if want["output"] != got["output"]:
        bad.append(
            "%s: output bytes %r where %r were due"
            % (what, got["output"].encode("latin-1"), want["output"].encode("latin-1"))
        )
    if want["code"] != got["code"]:
        bad.append(
            "%s: result %s where %s was due"
            % (what, code_name(got["code"]), code_name(want["code"]))
        )
    return bad


def row_differences(want, got):
    """What differs between an expected row and an observed one: the
    replies of the setup commands, the reply of the command and the three
    changes of the configuration (CHANGES). An expected row without one of
    the three differs from every observed row. Empty when the row is as
    expected."""
    lines = [
        [step["line"] for step in row["setup"]] + [row["line"]] for row in (want, got)
    ]
    if lines[0] != lines[1]:
        return [
            "the row has other commands: %s where %s were due" % (lines[1], lines[0])
        ]
    bad = []
    for want_step, got_step in zip(want["setup"], got["setup"]):
        bad += reply_differences("setup %r" % want_step["line"], want_step, got_step)
    bad += reply_differences("%r" % want["line"], want, got)
    if "output" not in got:
        return bad
    for key, what in CHANGES:
        if want.get(key) != got.get(key):
            bad.append(
                "%r: %s %s where %s was due"
                % (
                    want["line"],
                    what,
                    json.dumps(got.get(key)),
                    json.dumps(want.get(key)),
                )
            )
    return bad


def load_table(path):
    "The table of a file."
    with open(path, encoding="ascii") as f:
        return json.load(f)


def save_table(path, table):
    """Write a table: ASCII, every byte of an output as one escaped
    character, one entry of the start and one row per line."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    lists = [
        ' "%s": [\n%s\n ]'
        % (name, ",\n".join("  " + json.dumps(e) for e in table[name]))
        for name in ("start", "rows")
    ]
    with open(path, "w", encoding="ascii") as f:
        f.write('{\n "daemon": %s,\n' % json.dumps(table["daemon"]))
        f.write(",\n".join(lists) + "\n}\n")


def snapshot(reply):
    """The configuration tree in the Reply to SHOW. Every tree the recorder
    compares or saves comes through here: a reply that did not succeed is
    no snapshot, whatever bytes it has and wherever it stands in a row."""
    if reply.code != CMD_SUCCESS:
        raise AssertionError("a snapshot failed: %r" % (reply,))
    return config_tree(reply.output)


class Recorder:
    """Observes rows on one daemon of a router. It keeps the last
    configuration tree it observed (last), which is where the first change
    of the next row starts from."""

    def __init__(self, node, daemon="bgpd"):
        self.node = node
        self.daemon = daemon
        self.last = None

    def run(self, lines, session="a"):
        "The Replies to lines in one new session, without any check."
        return run_steps(self.node, [[session, self.daemon, line] for line in lines])

    def observe(self):
        "The configuration tree of the daemon now, from a session of its own."
        enable, reply = self.run(["enable", SHOW])
        if enable.code != CMD_SUCCESS:
            raise AssertionError("no snapshot, enable failed: %r" % (enable,))
        self.last = snapshot(reply)
        return self.last

    def start(self):
        "The configuration tree of the daemon now: the state a table starts from."
        return self.observe()

    def row(self, context, command):
        """Run command in a new session after `enable`, `configure
        terminal` and the lines of context, and return the observed row.
        The command runs only when every setup command returned
        CMD_SUCCESS. What did not run has no "output" in the row.

        The configuration is read after the setup, after the command
        returned and after the daemon ended the session of the command.
        The row holds the change from the last observation before the row
        to the first of the three ("setup_delta"), to the second ("delta")
        and to the third ("close_delta"). After a failed setup there is
        one observation, after the end of the session, and "close_delta"
        is the change from the last observation before the row."""
        previous = self.last if self.last is not None else self.observe()
        setup = ["enable", "configure terminal"] + list(context)
        steps = [["a", self.daemon, line, CMD_SUCCESS] for line in setup]
        steps += [["b", self.daemon, "enable", CMD_SUCCESS]]
        steps += [["b", self.daemon, SHOW, CMD_SUCCESS]]
        steps += [["a", self.daemon, command], ["b", self.daemon, SHOW, CMD_SUCCESS]]
        steps += [["a", self.daemon, None], ["b", self.daemon, SHOW, CMD_SUCCESS]]
        replies = run_steps(self.node, steps)
        row = {"setup": [{"line": line} for line in setup], "line": command}
        for step, reply in zip(row["setup"], replies):
            step.update(reply_row(step["line"], reply))
        if len(replies) < len(steps):
            if len(replies) > len(setup):
                raise AssertionError("a snapshot failed: %s" % (replies,))
            row["close_delta"] = tree_delta(previous, self.observe())
            return row
        entered, target, returned, _, closed = replies[-5:]
        row.update(reply_row(command, target))
        trees = [previous] + [snapshot(r) for r in (entered, returned, closed)]
        for (key, _), before, after in zip(CHANGES, trees, trees[1:]):
            row[key] = tree_delta(before, after)
        self.last = trees[-1]
        return row

    def table(self, steps):
        "Observe the rows of steps, a list of (context, command): the table."
        # the name of the daemon, also when it was reached by a socket path
        name = os.path.basename(self.daemon)
        table = {"daemon": name, "start": self.start(), "rows": []}
        for context, command in steps:
            table["rows"].append(self.row(context, command))
        if rebuild(table) != self.last:
            raise AssertionError("the table does not give its last snapshot")
        return table


def table_differences(want, got):
    "What differs between an expected table and an observed one, row by row."
    if len(want["rows"]) != len(got["rows"]):
        return [
            "the table has %d rows where %d were due: record it again"
            % (len(got["rows"]), len(want["rows"]))
        ]
    bad = []
    if want["daemon"] != got["daemon"]:
        bad.append(
            "the table is of %s where %s was due" % (got["daemon"], want["daemon"])
        )
    if want["start"] != got["start"]:
        bad.append(
            "the table starts from another configuration: %s"
            % json.dumps(tree_delta(want["start"], got["start"]))
        )
    for number, (want_row, got_row) in enumerate(zip(want["rows"], got["rows"])):
        bad += [
            "row %d: %s" % (number, text) for text in row_differences(want_row, got_row)
        ]
    return bad


def recording():
    "Whether the run records (pytest option --vty-record)."
    # pylint: disable=C0415
    from lib import topotest

    return bool(topotest.g_pytest_config.getoption("--vty-record"))


def settle_table(got, path, logdir, record):
    """In compare mode return what differs between the observed table got
    and the table file path, which is not written. In record mode (record
    is true, see recording()) write got into logdir under the name of path
    and return what kept a row from being recorded (a setup command that
    did not succeed)."""
    if not record:
        return table_differences(load_table(path), got)
    save_table(os.path.join(logdir, "vty-rows", os.path.basename(path)), got)
    return [
        "row %d: %r did not run: its setup failed: %s"
        % (number, row["line"], row["setup"])
        for number, row in enumerate(got["rows"])
        if "output" not in row
    ]


def check_table(node, steps, path, logdir, record, daemon="bgpd"):
    "Observe the table of steps on node and settle it, see settle_table()."
    return settle_table(Recorder(node, daemon).table(steps), path, logdir, record)


def replay(path, number, chunks):
    """Read one reply from the reads chunks (bytes each) with the socket
    reader and compare it with the reply of row number of the table path."""
    reads = list(chunks)
    reply = read_reply(lambda _size: reads.pop(0) if reads else b"")
    want = load_table(path)["rows"][number]
    bad = reply_differences("%r" % want["line"], want, reply_row(want["line"], reply))
    if any(reads):
        bad.append("%r: bytes after the reply: %r" % (want["line"], b"".join(reads)))
    return bad


def delta(path, number, before, after):
    """Compare the change between two outputs of `show running-config`
    (bytes) with the configuration change of row number of the table path."""
    want = load_table(path)["rows"][number]
    got = tree_delta(config_tree(before), config_tree(after))
    if want["delta"] == got:
        return []
    return [
        "%r: configuration change %s where %s was due"
        % (want["line"], json.dumps(got), json.dumps(want["delta"]))
    ]


def main(argv):
    "The socket client, or the replay and delta checks."
    if argv[:1] == ["serve"] and len(argv) == 2:
        json.dump(serve(json.loads(argv[1])), sys.stdout)
        return 0
    if argv[:1] == ["replay"] and len(argv) >= 4:
        bad = replay(argv[1], int(argv[2]), [bytes.fromhex(arg) for arg in argv[3:]])
    elif argv[:1] == ["delta"] and len(argv) == 5:
        with open(argv[3], "rb") as before, open(argv[4], "rb") as after:
            bad = delta(argv[1], int(argv[2]), before.read(), after.read())
    elif argv[:1] == ["rebuild"] and len(argv) == 2:
        try:
            rebuild(load_table(argv[1]))
            bad = []
        except ValueError as error:
            bad = [str(error)]
    else:
        sys.stderr.write(
            "usage: vty_recorder.py serve STEPS_AS_JSON\n"
            "       vty_recorder.py replay TABLE ROW HEX_OF_ONE_READ...\n"
            "       vty_recorder.py delta TABLE ROW BEFORE_FILE AFTER_FILE\n"
            "       vty_recorder.py rebuild TABLE\n"
        )
        return 2
    for line in bad:
        print("DIFFERENT " + line)
    if not bad:
        print("EQUAL")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
