# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
What `vtysh -c` leaves behind: its exit status, and on standard error why
a command did not run. vtysh talks to stand-ins for the daemons here, unix
sockets that answer each line as a daemon does: no daemon runs.
"""

import os
import pwd
import shutil
import socket
import subprocess
import tempfile
import threading

import pytest

VTYSH = os.path.abspath("../vtysh/vtysh")

# lib/command.h
CMD_SUCCESS = 0
CMD_WARNING = 1
CMD_ERR_NO_MATCH = 2
CMD_ERR_AMBIGUOUS = 3
CMD_ERR_INCOMPLETE = 4

RUNNING = ("mgmtd", "zebra", "bgpd", "staticd")

# a command of zebra at the configuration node, unknown in the nodes below it
ABOVE = "evpn mh mac-holdtime 1550"


# an answer: the daemon ends behind it
ENDS = -1


class Daemon:
    """The stand-in for one daemon: answers holds (text, status) by line, or
    ENDS."""

    def __init__(self, directory, name, answers):
        self.name = name
        self.answers = answers
        self.lines = []
        self.sock = socket.socket(socket.AF_UNIX)
        self.path = os.path.join(directory, name + ".vty")
        self.sock.bind(self.path)
        self.sock.listen(8)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        pending = b""
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                pending += data
                while b"\0" in pending:
                    line, pending = pending.split(b"\0", 1)
                    line = line.decode().strip()
                    self.lines.append(line)
                    answer = self.answers.get(line, ("", CMD_SUCCESS))
                    if answer == ENDS:
                        # nobody connects to it again, then the answer
                        self.sock.close()
                        os.unlink(self.path)
                        conn.sendall(bytes([0, 0, 0, CMD_SUCCESS]))
                        return
                    text, status = answer
                    conn.sendall(text.encode() + bytes([0, 0, 0, status]))


class Result:
    def __init__(self, proc, daemons):
        self.status = proc.returncode
        self.out = proc.stdout
        self.err = proc.stderr
        self.lines = {d.name: [l for l in d.lines if l != "enable"] for d in daemons}

    def __repr__(self):
        return "exit %d\nout: %r\nerr: %r\nsent: %r" % (
            self.status,
            self.out,
            self.err,
            self.lines,
        )


def commands(*lines):
    return [word for line in lines for word in ("-c", line)]


def vtysh(args, running=RUNNING, answers=None, stderr=subprocess.PIPE, typed=()):
    """vtysh with args beside the stand-ins running; answers: by daemon,
    what it does not answer with success and no text. typed: the lines on its
    standard input, read by the shell where args has no -c."""
    # a unix socket's path is short: not below pytest's directory
    directory = tempfile.mkdtemp(prefix="vt")
    daemons = []
    try:
        for name in running:
            daemons.append(Daemon(directory, name, (answers or {}).get(name, {})))
        user = pwd.getpwuid(os.geteuid()).pw_name
        with open(os.path.join(directory, "vtysh.conf"), "w", encoding="ascii") as conf:
            conf.write("username %s nopassword\n" % user)
        proc = subprocess.run(
            [VTYSH, "--vty_socket", directory, "--config_dir", directory] + args,
            input="".join(line + "\n" for line in typed),
            stdout=subprocess.PIPE,
            stderr=stderr,
            universal_newlines=True,
            env=dict(os.environ, HOME=directory),
            timeout=60,
            check=False,
        )
        return Result(proc, daemons)
    finally:
        for daemon in daemons:
            daemon.sock.close()
        shutil.rmtree(directory)


def refusal(name, line, status=CMD_ERR_NO_MATCH):
    "The answers of a daemon that refuses line as it does one it cannot parse."
    text = {
        CMD_ERR_NO_MATCH: "%% [%s] Unknown command: %s\n" % (name.upper(), line),
        CMD_ERR_AMBIGUOUS: "% Ambiguous command.\n",
        CMD_ERR_INCOMPLETE: "% Command incomplete.\n",
        CMD_WARNING: "% no such thing\n",
    }[status]
    return {name: {line: (text, status)}}


NOT_PARSED = [
    ("show frobnicate", "% Unknown command: show frobnicate"),
    ("show r", "% Ambiguous command: show r"),
    ("show", "% Command incomplete: show"),
]


@pytest.mark.parametrize("scope", [[], ["-d", "bgpd"]], ids=["all", "one-daemon"])
@pytest.mark.parametrize("line,why", NOT_PARSED, ids=["unknown", "ambiguous", "short"])
@pytest.mark.parametrize("place", ["alone", "first", "last", "in-one-string"])
def test_line_vtysh_cannot_parse(scope, line, why, place):
    """A line that vtysh does not know, alone and among others: not 0, why on
    standard output and on standard error, nothing behind it runs."""
    other = "show bgp summary"
    args = {
        "alone": commands(line),
        "first": commands(line, other),
        "last": commands(other, line),
        "in-one-string": commands(line + "\n" + other),
    }[place]
    got = vtysh(scope + args)
    assert got.status == 1, got
    assert got.out.splitlines() == [why], got
    assert got.err.splitlines() == [why], got
    assert got.lines["bgpd"] == ([other] if place == "last" else []), got


def test_one_stream_says_it_once():
    "Standard error and output in one file: why is there once."
    got = vtysh(commands("show frobnicate"), stderr=subprocess.STDOUT)
    assert got.status == 1, got
    assert got.out.splitlines() == ["% Unknown command: show frobnicate"], got


def test_no_error():
    "-n: 0, and nothing is said."
    got = vtysh(["-n"] + commands("show frobnicate", "show bgp summary"))
    assert (got.status, got.out, got.err) == (0, "", ""), got
    assert got.lines["bgpd"] == ["show bgp summary"], got


@pytest.mark.parametrize(
    "line,owners,said",
    [
        ("show ip ospf", "ospfd", "show ip ospf"),
        ("show ip route", "zebra", "show ip route"),
        ("show route-map", "zebra", "show route-map"),
        ("show route-map json", "zebra", "show route-map  json"),
        ("show ip access-list", "zebra", "show ip access-list"),
        ("show ipv6 prefix-list", "zebra", "show ipv6 prefix-list"),
        ("show work-queues zebra", "zebra", "show work-queues"),
        ("show memory zebra", "zebra", "show memory"),
        ("show memory zebra json", "zebra", "show memory json"),
        (
            "show yang operational-data /frr-vrf:lib zebra",
            "zebra",
            "show yang operational-data /frr-vrf:lib",
        ),
    ],
)
def test_command_of_other_daemons(line, owners, said):
    """-d of a daemon that does not take the command, which others do: not 0,
    the message names both, the daemon gets nothing. said: the line of the
    message, without the name of the daemon that the command ends with."""
    got = vtysh(["-d", "staticd"] + commands(line))
    assert got.status == 1, got
    assert got.err.startswith("% staticd does not know the command, it is one of "), got
    assert owners in got.err and got.err.endswith(": %s\n" % said), got
    assert got.lines["staticd"] == [], got


def test_configuration_of_other_daemons():
    "The same for a line of the configuration that several daemons take."
    got = vtysh(["-d", "staticd"] + commands("configure terminal", "nexthop-group X"))
    assert got.status == 1, got
    assert got.err.startswith("% staticd does not know the command, it is one of "), got
    assert got.lines["staticd"] == ["configure terminal"], got


@pytest.mark.parametrize(
    "line,said",
    [
        ("show ip ospf", "ospfd is not running\n"),
        ("show memory ospfd", "ospfd is not running\n"),
        ("show memory ospfd json", "ospfd is not running\n"),
        ("show ip access-list", None),
        ("show route-map", None),
    ],
)
def test_no_daemon_of_the_command_runs(line, said):
    "Without -d: a command none of whose daemons runs fails and names them."
    got = vtysh(commands(line), running=("staticd",))
    assert got.status == 1, got
    if said:
        assert got.err == said, got
    else:
        assert got.err.startswith("none of ") and "zebra" in got.err, got
        assert got.err.endswith(" is running\n"), got


def test_some_daemon_of_the_command_runs():
    "One of the daemons of the command is enough, those that do not run are no error."
    got = vtysh(commands("show ip access-list"), running=("staticd", "zebra"))
    assert (got.status, got.err) == (0, ""), got
    assert got.lines["zebra"] == ["do show ip access-list"], got


REFUSED_BY_DAEMON = [
    # the line, what the daemon gets
    ("show bgp summary", "show bgp summary"),
    ("show route-map", "do show route-map"),
    ("show route-map json", "do show route-map  json"),
    ("show ip prefix-list", "do show ip prefix-list"),
    ("show memory", "do show memory"),
    ("show memory bgpd", "do show memory"),
    ("show memory json", "do show memory json"),
    ("show modules", "do show modules"),
    ("show error 999999999", "do show error 999999999"),
]


@pytest.mark.parametrize("scope", [[], ["-d", "bgpd"]], ids=["all", "one-daemon"])
@pytest.mark.parametrize(
    "line,sent", REFUSED_BY_DAEMON, ids=[line for line, _ in REFUSED_BY_DAEMON]
)
@pytest.mark.parametrize(
    "status,why",
    [
        (CMD_ERR_NO_MATCH, "% bgpd does not know the command: "),
        (CMD_ERR_AMBIGUOUS, "% bgpd finds the command ambiguous: "),
        (CMD_ERR_INCOMPLETE, "% bgpd finds the command incomplete: "),
    ],
    ids=["unknown", "ambiguous", "incomplete"],
)
def test_daemon_does_not_know_the_line(scope, line, sent, status, why):
    """vtysh knows the command, bgpd does not: not 0, bgpd's words on standard
    output, why with its name on standard error, also where others know it."""
    answers = refusal("bgpd", sent, status)
    got = vtysh(scope + commands(line, "show version"), answers=answers)
    assert got.status == 1, got
    assert answers["bgpd"][sent][0].strip() in got.out, got
    named = sent[len("do ") :] if sent.startswith("do ") else sent
    assert why + named in got.err.splitlines(), got
    assert "FRRouting" not in got.out, got


@pytest.mark.parametrize("line", ["show route-map", "show memory", "show bgp summary"])
def test_warning_is_no_failure(line):
    "CMD_WARNING of a daemon (there is no such thing) stays 0."
    sent = line if "bgp" in line else "do " + line
    answers = refusal("bgpd", sent, CMD_WARNING)
    got = vtysh(commands(line), answers=answers)
    assert (got.status, got.err) == (0, ""), got
    assert "% no such thing" in got.out, got


def test_known_commands():
    "Commands that run: 0 and nothing on standard error."
    lines = ["show version", "show ip route", "show route-map", "show memory bgpd"]
    for scope in ([], ["-d", "bgpd"]):
        known = [l for l in lines if not scope or l != "show ip route"]
        got = vtysh(scope + commands(*known))
        assert (got.status, got.err) == (0, ""), got


@pytest.mark.parametrize(
    "lines,status",
    [
        (["configure terminal", "router ospf"], 0),
        (["configure terminal", "nexthop-group X"], 0),
        (["show route-map"], 0),
        (["configure terminal", "frobnicate"], 1),
    ],
)
def test_dry_run_misses_no_daemon(lines, status):
    "-C checks the lines: no daemon is asked, so none is missing."
    got = vtysh(["-C"] + commands(*lines))
    assert got.status == status, got
    assert "running" not in got.err and "not know" not in got.err, got
    assert not any(got.lines.values()), got


@pytest.mark.parametrize("how", ["typed", "commands"])
@pytest.mark.parametrize(
    "child", ["interface lo", "router ospf"], ids=["several-daemons", "one-daemon"]
)
def test_parent_command_after_a_node_of_no_daemon(how, child):
    """A node none of whose daemons runs, entered in the shell or with -n. A
    command of the node above it goes to its daemon from there: on its way
    vtysh leaves the node, which no daemon has to know."""
    lines = ["configure terminal", child, ABOVE]
    if how == "typed":
        got = vtysh([], running=("zebra",), typed=lines)
    else:
        got = vtysh(["-n"] + commands(*lines), running=("zebra",))
    assert got.status == 0, got
    assert got.lines["zebra"] == ["configure terminal", ABOVE], got
    assert got.err.count("running") == 1, got


@pytest.mark.parametrize("word", ["exit", "quit"])
def test_leave_a_node_of_no_daemon(word):
    "Typed, they leave the node as well, and say nothing of a daemon."
    got = vtysh(
        [],
        running=("zebra",),
        typed=["configure terminal", "router ospf", word, ABOVE],
    )
    assert got.lines["zebra"] == ["configure terminal", ABOVE], got
    assert got.err.count("running") == 1, got


@pytest.mark.parametrize("line", ["show memory", "show memory json", "show route-map"])
def test_the_daemon_ends_between_two_commands(line):
    "Nobody is left that could answer the second command: it fails and says so."
    first = "show bgp summary"
    got = vtysh(["-d", "bgpd"] + commands(first, line), answers={"bgpd": {first: ENDS}})
    assert got.status == 1, got
    assert "bgpd" in got.err.splitlines()[-1], got


@pytest.mark.parametrize("line", ["interface lo", "vrf X"])
def test_daemon_left_out_takes_the_line(line):
    """--deliver-not-mgmtd: mgmtd takes the line, by another vtysh. That no
    other daemon that takes it runs is no failure."""
    got = vtysh(
        ["--deliver-not-mgmtd"] + commands("configure terminal", line),
        running=("mgmtd", "zebra"),
    )
    assert (got.status, got.err) == (0, ""), got
    assert got.lines["mgmtd"] == [], got


def test_marked_file(tmp_path):
    "-m marks a file, whether daemons run or not: 0, and not a word of them."
    path = tmp_path / "marked.conf"
    path.write_text("router ospf\n ospf router-id 10.0.0.1\nexit\n")
    for running in (RUNNING, ()):
        got = vtysh(["-m", "-f", str(path)], running=running)
        assert (got.status, got.err) == (0, ""), got
        assert got.out.splitlines()[-1] == "end" and "router ospf" in got.out, got
        assert not any(got.lines.values()), got
