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
- No interval without a compared change: against the fixed table of two
  rows, a daemon that changes another line while a context line succeeds,
  or while it ends the session of a command, fails at that row and at that
  change, for the first row and for the second. The same daemon without
  the change passes.
"""

import glob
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
        {"at": 9, "removed": [], "added": [[family, "nexthop vpn export 10.0.0.9"]]}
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
SHOW = vty_recorder.SHOW
OBSERVE = ["enable", SHOW]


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
                self.ended(mode)
                sock.close()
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

    def ended(self, mode):
        "A session that went through the lines of mode ends."
        if "configure terminal" in mode:
            self.seen.append("ended")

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
            "at": 4,
            "removed": [],
            "added": [
                [["router bgp 65001", FAMILIES[0]], "nexthop vpn export 10.0.0.9"]
            ],
        }
    ]
    assert table["rows"][1]["delta"] == []
    for row in table["rows"]:
        assert list(row)[-3:] == ["setup_delta", "delta", "close_delta"]
        assert row["setup_delta"] == [] and row["close_delta"] == []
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
    assert row["close_delta"] == [] and "delta" not in row
    assert (
        daemon.seen
        == OBSERVE
        + ["enable", "configure terminal"]
        + [
            "router bgp 1",
            "ended",
        ]
        + OBSERVE
    )
    want = dict(row, output="", code=0, delta=[])
    want["setup"] = [dict(step, output="", code=0) for step in row["setup"]]
    bad = vty_recorder.row_differences(want, row)
    assert len(bad) == 4 and "'router bgp 1': output bytes" in bad[0], bad
    assert "CMD_ERR_NO_MATCH (2)" in bad[1], bad
    assert bad[2].startswith("setup 'address-family ipv4 unicast' did not run"), bad
    assert bad[3].startswith("'x y' did not run"), bad


def test_the_snapshots_are_taken_around_the_command(tmp_path, daemons):
    """Before the row, after the setup, after the command returned and
    after the daemon ended the session of the command."""
    daemon, name = daemons("order")
    recorder = vty_recorder.Recorder(Node(), name)
    recorder.row(["router bgp 65001", FAMILIES[0]], "x y")
    setup = ["enable", "configure terminal", "router bgp 65001", FAMILIES[0]]
    assert daemon.seen == OBSERVE + setup + OBSERVE + ["x y", SHOW, "ended", SHOW]
    del daemon.seen[:]
    recorder.row(["router bgp 65001", FAMILIES[0]], "x y")
    assert daemon.seen == setup + OBSERVE + ["x y", SHOW, "ended", SHOW]


class WarningShow(Daemon):
    """A stand-in whose show running-config number `which` (counted from 1)
    answers with the configuration and CMD_WARNING in place of success."""

    def __init__(self, directory, which):
        self.which = which
        self.shows = 0
        super().__init__(directory)

    def command(self, mode, line):
        output, code = super().command(mode, line)
        if line == SHOW:
            self.shows += 1
            if self.shows == self.which:
                code = vty_recorder.CMD_WARNING
        return output, code


# the start of the table, then the three snapshots of its first row: after
# the setup, after the command, after the end of the command's session
@pytest.mark.parametrize("which", [1, 2, 3, 4])
def test_a_snapshot_that_did_not_succeed_is_no_snapshot(tmp_path, which):
    daemon = WarningShow(str(tmp_path), which)
    try:
        with pytest.raises(AssertionError, match="snapshot"):
            check(daemon.path[: -len(".vty")], tmp_path, record=True)
    finally:
        daemon.close()
    assert daemon.shows == which


def test_a_table_without_the_three_changes_differs():
    "A row recorded before the three observations has to be recorded again."
    row = vty_recorder.load_table(ROWS)["rows"][IPV4_ROW]
    for key in ("setup_delta", "close_delta"):
        old = {name: value for name, value in row.items() if name != key}
        bad = vty_recorder.row_differences(old, row)
        assert len(bad) == 1 and "where null was due" in bad[0], bad


RED = "router bgp 65001 vrf RED"
ROUTER_ID = [[RED], "bgp router-id 10.0.0.1"]
DRIFTED = [[RED], "bgp router-id 10.0.0.2"]


class Drifting(Daemon):
    """A stand-in that answers as the fixed table rows.json says: its
    configuration is before.conf, and ipv4.conf once the command of the
    first row ran. When drift is (moment, row), the router ID of RED
    changes as well: at "setup" while the context line `router bgp 65001
    vrf RED` of that row succeeds, at "close" while the daemon ends the
    session that ran the command of that row."""

    def __init__(self, directory, drift=None):
        self.drift = drift
        self.rows = [row["line"] for row in vty_recorder.load_table(ROWS)["rows"]]
        self.contexts = 0
        self.ipv4 = self.drifted = False
        super().__init__(directory)

    def command(self, mode, line):
        if line == SHOW:
            out = data("ipv4.conf" if self.ipv4 else "before.conf")
            if self.drifted:
                out = out.replace(b"router-id 10.0.0.1", b"router-id 10.0.0.2")
            return out.decode(), 0
        mode.append(line)
        if line == RED:
            self.drifted |= self.drift == ("setup", self.contexts)
            self.contexts += 1
        if line == self.rows[IPV4_ROW]:
            self.ipv4 = True
        if line == self.rows[SID_ROW]:
            return ANSWER.decode(), 13
        return "", 0

    def ended(self, mode):
        for number, line in enumerate(self.rows):
            if mode[-1:] == [line] and self.drift == ("close", number):
                self.drifted = True


def drift_check(tmp_path, drift):
    "What differs between the fixed table and a Drifting daemon."
    daemon = Drifting(str(tmp_path), drift)
    table = vty_recorder.load_table(ROWS)
    steps = [
        ([step["line"] for step in row["setup"][2:]], row["line"])
        for row in table["rows"]
    ]
    name = daemon.path[: -len(".vty")]
    try:
        return vty_recorder.check_table(Node(), steps, ROWS, str(tmp_path), False, name)
    finally:
        daemon.close()


def test_the_fixed_table_passes_without_a_drift(tmp_path):
    assert drift_check(tmp_path, None) == []


@pytest.mark.parametrize("number", [IPV4_ROW, SID_ROW])
def test_a_change_during_the_setup_fails_the_fixed_table(tmp_path, number):
    """The context line succeeds with its recorded reply and the reply and
    the change of the command are the recorded ones."""
    change = [{"at": 5, "removed": [ROUTER_ID], "added": [DRIFTED]}]
    line = vty_recorder.load_table(ROWS)["rows"][number]["line"]
    assert drift_check(tmp_path, ("setup", number)) == [
        "row %d: %r: configuration change during the setup %s where [] was due"
        % (number, line, vty_recorder.json.dumps(change))
    ]


@pytest.mark.parametrize("number", [IPV4_ROW, SID_ROW])
def test_a_change_at_the_end_of_the_session_fails_the_fixed_table(tmp_path, number):
    "Also behind the last command of the table, where no row follows."
    change = [{"at": 5, "removed": [ROUTER_ID], "added": [DRIFTED]}]
    line = vty_recorder.load_table(ROWS)["rows"][number]["line"]
    assert drift_check(tmp_path, ("close", number)) == [
        "row %d: %r: configuration change at the end of the session %s"
        " where [] was due" % (number, line, vty_recorder.json.dumps(change))
    ]


def test_the_saved_start_and_changes_give_the_last_snapshot():
    """The file alone replays: its start and the changes of its rows give
    the configuration after the last row, the line of the version left out
    of both."""
    table = vty_recorder.load_table(ROWS)
    assert vty_recorder.rebuild(table) == vty_recorder.config_tree(data("ipv4.conf"))
    assert table["start"] == vty_recorder.config_tree(data("before.conf"))


def test_a_change_that_does_not_fit_the_start_is_refused():
    "A position counted in another tree than the saved start does not replay."
    table = vty_recorder.load_table(ROWS)
    edit = table["rows"][IPV4_ROW]["delta"][0]
    edit["at"] += 1
    assert vty_recorder.rebuild(table) != vty_recorder.config_tree(data("ipv4.conf"))
    edit["removed"] = [ROUTER_ID]
    with pytest.raises(ValueError, match="row 0, delta"):
        vty_recorder.rebuild(table)


def test_a_change_at_the_end_appends_and_one_behind_it_is_refused():
    table = vty_recorder.load_table(ROWS)
    table["rows"] = table["rows"][:1]
    end = len(vty_recorder.rebuild(table))
    more = {"at": end, "removed": [], "added": [DRIFTED]}
    table["rows"][0]["close_delta"] = [more]
    assert vty_recorder.rebuild(table)[-1] == DRIFTED
    for at in (end + 1, 1000000, -1):
        more["at"] = at
        with pytest.raises(ValueError, match="row 0, close_delta"):
            vty_recorder.rebuild(table)


def test_changes_that_are_not_in_order_are_refused():
    tree = [[[], "a"], [[], "b"], [[], "c"]]
    first = {"at": 0, "removed": [tree[0]], "added": []}
    last = {"at": 2, "removed": [tree[2]], "added": []}
    assert vty_recorder.apply_delta(tree, [first, last]) == [tree[1]]
    with pytest.raises(ValueError, match="not behind"):
        vty_recorder.apply_delta(tree, [last, first])
    with pytest.raises(ValueError, match="not behind"):
        vty_recorder.apply_delta(tree, [first, first])


def test_every_table_of_the_tree_replays():
    "Each committed table gives a tree from its own start and changes."
    here = os.path.dirname(os.path.abspath(__file__))
    top = os.path.dirname(os.path.dirname(here))
    tables = sorted(glob.glob(os.path.join(top, "*", "vty_rows*", "*.json")))
    # every directory of tables, also the ones with an area in the name
    kinds = {os.path.basename(os.path.dirname(path)) for path in tables}
    assert {"vty_rows", "vty_rows_identity", "vty_rows_lifecycle"} <= kinds, kinds
    for path in tables:
        table = vty_recorder.load_table(path)
        assert not any(e[1].startswith("frr version ") for e in table["start"]), path
        vty_recorder.rebuild(table)


def test_a_table_of_another_daemon_differs():
    table = vty_recorder.load_table(ROWS)
    other = dict(table, daemon="zebra")
    assert vty_recorder.table_differences(table, other) == [
        "the table is of zebra where bgpd was due"
    ]


def test_bytes_after_the_reply_fail_the_fixed_expectation():
    "A second chunk behind a whole reply is no part of one answer."
    whole = ANSWER + b"\0\0\0\x0d"
    assert vty_recorder.replay(ROWS, SID_ROW, [whole]) == []
    bad = vty_recorder.replay(ROWS, SID_ROW, [whole, b"x"])
    assert len(bad) == 1 and "bytes after the reply" in bad[0], bad
