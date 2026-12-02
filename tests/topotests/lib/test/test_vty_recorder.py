# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The recorder of lib/vty_recorder.py keeps what a daemon answers byte for
byte and sees every change of the configuration. No topology.

- Wire: known reply bytes go through the socket reader the live client
  uses. The recorded bytes and the code are the ones sent, wherever the
  reads cut the end marker. With the expectation held fixed, a reply that
  gained a final newline, a trailing space or a blank line, or another
  code, fails the comparison.
- Configuration: for an expected line in the IPv4 address family, only the
  snapshot with the line there passes. The line in IPv6 only, in both
  families, twice, and with two other lines exchanged all fail.
- Tables: record mode writes the file, compare mode leaves it untouched,
  and a command under test does not run after a failed setup command. The
  daemon is a stand-in on a socket that speaks the protocol of lib/vty.c.
"""

import os
import shutil
import socket
import subprocess
import sys
import threading

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import vty_recorder
from vty_recorder import Reply, Session, WireError, read_reply

DATA = os.path.join(CWD, "vty_recorder")
ROWS = os.path.join(DATA, "rows.json")
IPV4_ROW, SID_ROW = 0, 1

# What bgpd answers to `sid vpn export auto` while a unicast SID is
# configured (bgp_vpn_cfg.c): two lines, the second one without a newline.
ANSWER = b"sid export is configured on unicast\nRemove it before configuring sid vpn"
FAILED = bytes([vty_recorder.CMD_WARNING_CONFIG_FAILED])
MARK = b"\0\0\0"

REPLIES = [
    ("unterminated", ANSWER, 13),
    ("final newline", ANSWER + b"\n", 13),
    ("trailing space", ANSWER + b" ", 13),
    ("extra blank line", ANSWER + b"\n\n", 13),
    ("silent success", b"", 0),
    ("silent warning", b"", 1),
]


def reads(*chunks):
    "A recv() that returns chunks one by one, then the end of the session."
    left = list(chunks)
    return lambda _size: left.pop(0) if left else b""


def data(name):
    with open(os.path.join(DATA, name), "rb") as f:
        return f.read()


@pytest.mark.parametrize("name,output,code", REPLIES)
def test_the_live_client_keeps_the_bytes_and_the_code(name, output, code):
    "Through Session.run() over a real socket: the reply is what was sent."
    ours, theirs = socket.socketpair()
    theirs.sendall(output + MARK + bytes([code]))
    reply = Session(ours).run("sid vpn export auto")
    assert reply == Reply(output, code), name
    assert theirs.recv(100) == b"sid vpn export auto\0"
    ours.close()
    theirs.close()


@pytest.mark.parametrize("name,output,code", REPLIES)
def test_the_end_marker_may_be_split_across_reads(name, output, code):
    "Every cut of the wire bytes into two reads, and one byte per read."
    wire = output + MARK + bytes([code])
    for cut in range(1, len(wire)):
        assert read_reply(reads(wire[:cut], wire[cut:])) == Reply(output, code), name
    assert read_reply(reads(*[wire[i : i + 1] for i in range(len(wire))])) == Reply(
        output, code
    )
    assert read_reply(reads(ANSWER + b"\0\0", b"\0" + FAILED)) == Reply(ANSWER, 13)


def test_the_reader_refuses_what_is_not_one_reply():
    for chunks in (
        (ANSWER,),
        (ANSWER + b"\0\0",),
        (ANSWER + MARK,),
        (ANSWER + MARK + FAILED + b"x",),
        (ANSWER + b"\0x\0\0" + FAILED,),
    ):
        with pytest.raises(WireError):
            read_reply(reads(*chunks))


def test_the_fixed_row_holds_the_unterminated_answer():
    "The committed row is what recording the known reply gives."
    reply = read_reply(reads(ANSWER + MARK + FAILED))
    row = vty_recorder.load_table(ROWS)["rows"][SID_ROW]
    assert vty_recorder.reply_row("sid vpn export auto", reply) == {
        "line": row["line"],
        "output": row["output"],
        "code": row["code"],
    }
    assert row["output"].encode("latin-1") == ANSWER and row["code"] == 13


@pytest.mark.parametrize("name,output,code", REPLIES)
def test_a_changed_reply_fails_the_fixed_expectation(name, output, code):
    "The expectation stays the committed row, the reply on the wire varies."
    bad = vty_recorder.replay(
        ROWS, SID_ROW, [output + MARK[:2], MARK[2:] + bytes([code])]
    )
    assert bool(bad) == (name != "unterminated"), (name, bad)


def test_a_wrong_code_alone_fails_the_fixed_expectation():
    bad = vty_recorder.replay(ROWS, SID_ROW, [ANSWER + MARK + b"\x01"])
    assert len(bad) == 1 and "CMD_WARNING (1)" in bad[0], bad
    assert "CMD_WARNING_CONFIG_FAILED (13)" in bad[0], bad


def test_a_table_file_keeps_every_byte(tmp_path):
    "Writing and reading a table changes no byte of an output."
    for _, output, code in REPLIES + [("all bytes", bytes(range(1, 256)), 2)]:
        row = vty_recorder.reply_row("x", Reply(output, code))
        table = {"daemon": "bgpd", "start": [], "rows": [row]}
        path = str(tmp_path / "t" / "table.json")
        vty_recorder.save_table(path, table)
        assert vty_recorder.load_table(path) == table
        assert (
            vty_recorder.load_table(path)["rows"][0]["output"].encode("latin-1")
            == output
        )


@pytest.mark.parametrize(
    "after,passes",
    [
        ("ipv4.conf", True),
        ("ipv6.conf", False),
        ("both.conf", False),
        ("doubled.conf", False),
        ("swapped.conf", False),
        ("before.conf", False),
    ],
)
def test_only_the_ipv4_snapshot_passes_the_ipv4_row(after, passes):
    """The expected change is the line in RED's IPv4 address family. The
    other snapshots have it in IPv6 only, in both, twice in IPv4, in IPv4
    with two lines of IPv6 exchanged, and nowhere."""
    bad = vty_recorder.delta(ROWS, IPV4_ROW, data("before.conf"), data(after))
    assert (not bad) == passes, bad


def test_the_fixed_ipv4_row_is_the_recorded_change():
    row = vty_recorder.load_table(ROWS)["rows"][IPV4_ROW]
    family = ["router bgp 65001 vrf RED", "address-family ipv4 unicast"]
    assert row["delta"] == [
        {"at": 10, "removed": [], "added": [[family, "nexthop vpn export 10.0.0.9"]]}
    ]


def test_the_tree_keeps_stanza_order_and_copies():
    tree = vty_recorder.config_tree(b"a\n b \n !\n  c\n b \n!\n\nd\n")
    assert tree == [
        [[], "a"],
        [["a"], "b "],
        [["a", "b "], "c"],
        [["a"], "b "],
        [[], "d"],
    ]
    swapped = [tree[0], tree[1], tree[3], tree[2], tree[4]]
    assert vty_recorder.tree_delta(tree, tree) == []
    assert vty_recorder.tree_delta(tree, swapped) != []
    assert vty_recorder.tree_delta(tree, tree + [tree[4]]) == [
        {"at": 5, "removed": [], "added": [[[], "d"]]}
    ]


def test_a_row_names_what_differs():
    row = vty_recorder.load_table(ROWS)["rows"][IPV4_ROW]
    assert vty_recorder.row_differences(row, row) == []
    setup = [dict(step) for step in row["setup"]]
    setup[2] = dict(setup[2], output="% no\n", code=13)
    bad = vty_recorder.row_differences(row, dict(row, setup=setup))
    assert len(bad) == 2 and all(
        "setup 'router bgp 65001 vrf RED'" in b for b in bad
    ), bad
    bad = vty_recorder.row_differences(row, dict(row, delta=[]))
    assert len(bad) == 1 and "configuration change" in bad[0], bad
    bad = vty_recorder.row_differences(row, dict(row, line="other"))
    assert len(bad) == 1 and "other commands" in bad[0], bad


FAMILIES = ["address-family ipv4 unicast", "address-family ipv6 unicast"]


class Daemon:
    """A stand-in daemon on a socket: sessions with a mode, a running
    configuration of two address families, and `nexthop vpn export A`,
    which adds its line to the families that where(family) names."""

    def __init__(self, directory, where=lambda family: [family]):
        self.path = os.path.join(directory, "bgpd.vty")
        self.where = where
        self.lines = {family: ["rd vpn export 65001:1"] for family in FAMILIES}
        self.seen = []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(8)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                sock = self.server.accept()[0]
            except OSError:
                return
            threading.Thread(target=self.session, args=(sock,), daemon=True).start()

    def session(self, sock):
        mode = []
        buf = b""
        while True:
            got = sock.recv(4096)
            if not got:
                return
            buf += got
            while b"\0" in buf:
                line, buf = buf.split(b"\0", 1)
                output, code = self.command(mode, line.decode())
                sock.sendall(output.encode() + MARK + bytes([code]))

    def command(self, mode, line):
        self.seen.append(line)
        if line == "show running-config":
            out = "Current configuration:\n!\nfrr version 1\nrouter bgp 65001\n"
            for family in FAMILIES:
                out += " !\n %s\n" % family
                out += "".join("  %s\n" % text for text in self.lines[family])
                out += " exit-address-family\n"
            return out + "exit\n!\nend\n", 0
        if line in ("enable", "configure terminal", "router bgp 65001") + tuple(
            FAMILIES
        ):
            mode.append(line)
            return "", 0
        if line.startswith("nexthop vpn export ") and mode[-1] in FAMILIES:
            for family in self.where(mode[-1]):
                self.lines[family].append(line)
            return "", 0
        return "%% [BGP] Unknown command: %s\n" % line, 2

    def close(self):
        self.server.close()


class Node:
    "A node that runs the socket client where the stand-in daemon is."
    name = "r1"

    def __init__(self):
        self.net = self

    def cmd_status(self, cmd, **_kwargs):
        done = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, check=False
        )
        return done.returncode, done.stdout, done.stderr


STEPS = [
    (["router bgp 65001", FAMILIES[0]], "nexthop vpn export 10.0.0.9"),
    (["router bgp 65001", FAMILIES[0]], "nexthop vpn export"),
]


@pytest.fixture(name="daemons")
def fixture_daemons(tmp_path):
    made = []

    def make(name, **kwargs):
        os.mkdir(str(tmp_path / name))
        made.append(Daemon(str(tmp_path / name), **kwargs))
        # an absolute daemon name is the socket path without ".vty"
        return made[-1], made[-1].path[: -len(".vty")]

    yield make
    for daemon in made:
        daemon.close()


def check(daemon, tmp_path, record):
    path = str(tmp_path / "suite" / "table.json")
    logdir = str(tmp_path / "logs")
    return vty_recorder.check_table(Node(), STEPS, path, logdir, record, daemon=daemon)


def test_record_writes_and_compare_leaves_the_table(tmp_path, daemons):
    _, name = daemons("record")
    assert check(name, tmp_path, record=True) == []
    recorded = str(tmp_path / "logs" / "vty-rows" / "table.json")
    table = vty_recorder.load_table(recorded)
    assert [row["code"] for row in table["rows"]] == [0, 2]
    assert table["rows"][1]["output"] == "% [BGP] Unknown command: nexthop vpn export\n"
    assert table["rows"][0]["delta"] == [
        {
            "at": 5,
            "removed": [],
            "added": [
                [["router bgp 65001", FAMILIES[0]], "nexthop vpn export 10.0.0.9"]
            ],
        }
    ]
    assert table["rows"][1]["delta"] == []
    assert ["frr version 1"] not in [entry[1:] for entry in table["start"]]

    os.mkdir(str(tmp_path / "suite"))
    path = str(tmp_path / "suite" / "table.json")
    shutil.copy(recorded, path)
    os.chmod(path, 0o444)
    os.remove(recorded)
    before = (data_of(path), os.stat(path).st_mtime_ns)
    _, name = daemons("compare")
    assert check(name, tmp_path, record=False) == []
    assert (data_of(path), os.stat(path).st_mtime_ns) == before
    assert not os.path.exists(recorded)

    for number, where in enumerate(
        (
            lambda family: [FAMILIES[1]],
            lambda family: FAMILIES,
            lambda family: [family] * 2,
        )
    ):
        _, name = daemons("wrong%d" % number, where=where)
        bad = check(name, tmp_path, record=False)
        assert bad and bad[0].startswith(
            "row 0: 'nexthop vpn export 10.0.0.9': config"
        ), bad
    assert (data_of(path), os.stat(path).st_mtime_ns) == before


def data_of(path):
    with open(path, "rb") as f:
        return f.read()


def test_the_command_does_not_run_after_a_failed_setup(tmp_path, daemons):
    daemon, name = daemons("setup")
    row = vty_recorder.Recorder(Node(), name).row(["router bgp 1", FAMILIES[0]], "x y")
    assert [step.get("code") for step in row["setup"]] == [0, 0, 2, None]
    assert "output" not in row
    assert daemon.seen == ["enable", "configure terminal", "router bgp 1"]
    want = dict(row, output="", code=0, delta=[])
    want["setup"] = [dict(step, output="", code=0) for step in row["setup"]]
    bad = vty_recorder.row_differences(want, row)
    assert len(bad) == 4 and "'router bgp 1': output bytes" in bad[0], bad
    assert "CMD_ERR_NO_MATCH (2)" in bad[1], bad
    assert bad[2].startswith("setup 'address-family ipv4 unicast' did not run"), bad
    assert bad[3].startswith("'x y' did not run"), bad


def test_the_snapshots_are_taken_around_the_command(tmp_path, daemons):
    "Before: after the setup. After: after the command returned."
    daemon, name = daemons("order")
    vty_recorder.Recorder(Node(), name).row(["router bgp 65001", FAMILIES[0]], "x y")
    show = "show running-config"
    assert daemon.seen == ["enable", "configure terminal", "router bgp 65001"] + [
        FAMILIES[0],
        "enable",
        show,
        "x y",
        show,
    ]
