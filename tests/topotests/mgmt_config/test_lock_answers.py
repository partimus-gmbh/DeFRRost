#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The answers mgmtd gives to a LOCK, an UNLOCK, a COMMIT and an EDIT of a
native frontend session, word for word, in each state of what holds the
datastores: another session's lock, a commit of another session, the
session's own commit, the first configurations of two backends at once.

- A lock is held per datastore and CLI engine. A second LOCK by the holder
  succeeds, an UNLOCK of a free part succeeds, an UNLOCK of another's part
  is refused naming the holder.
- While a commit runs, no LOCK of a part its session does not hold, no
  other commit and no committing edit is admitted, the session's own
  included: the refusal names the commit's transaction.
- While backends read running for their first configurations, every
  commit kind is refused as busy, running cannot be locked or unlocked,
  until the last of them is done. A backend's first configuration waits
  while a commit runs.
- A session that ends frees what it holds at once, also while its commit
  runs on. mgmtd ends with parts held and a commit open.

The runners build with AddressSanitizer: mgmtd must run and report nothing.
"""

import copy
import json
import os
import re
import select
import shlex
import signal
import subprocess

import pytest
from lib import topotest
from lib.mgmt_apply_order import HOLD, RELEASE, apply_state, held, hook, wait
from lib.mgmt_edit import (
    backend_init_held,
    datastore,
    lock_holder,
    mgmtd_asan_reports,
    mgmtd_sound,
)
from lib.static_sids import sid_lines, sid_text
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

HOLD_VALIDATE = "mgmt backend test hold-validate"
RELEASE_VALIDATE = "mgmt backend test release-validate"
BASE = "fcbb:bbbb:1:fe60::/64"
ROUTING = "/frr-routing:routing"
INIT = "held by mgmtd for the initial configuration of a backend"
INIT_COMMIT = (
    "running is held by mgmtd for the initial configuration of a backend, try again"
)

# A native session driven line by line from stdin. Each command prints one
# line: OK, SENT, ID and the session-id, or REFUSED, the error and mgmtd's
# text. "send-commit" and "send-edit" do not wait, "answer" waits for the
# next answer of mgmtd.
CLIENT = r"""
import struct, sys, socket

sys.path.insert(0, sys.argv[1])
from lib import fe_client as fe

DS = {"running": fe.RUNNING_DS, "candidate": fe.CANDIDATE_DS}
ENGINE = {"legacy": 0, "md": 1}
ACTION = {
    "apply": fe.COMMIT_ACTION_APPLY,
    "abort": fe.COMMIT_ACTION_ABORT,
    "validate": fe.COMMIT_ACTION_VALIDATE,
}

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect("/var/run/frr/mgmtd_fe.sock")
sess = fe.Session(sock)


def answer():
    try:
        sess.recv_native_msg()
    except fe.NativeMessageError as error:
        return "REFUSED %d %s" % (error.error, error.errstr.decode("utf-8", "replace"))
    return "OK"


def send(code, fixed, tail=b"", vsplit=0):
    req_id = sess.get_next_req_id()
    mdata = struct.pack(fe.MSG_FMT_HDR, code, vsplit, sess.sess_id, req_id)
    sess.send_native_msg(mdata + fixed + tail)


def lock(words, on):
    send(fe.MSG_CODE_LOCK, struct.pack("=BBB5x", DS[words[1]], on, ENGINE[words[2]]))


def commit(words):
    fixed = struct.pack(
        "=BBBBBB2x",
        fe.CANDIDATE_DS,
        fe.RUNNING_DS,
        ACTION[words[1]],
        int(words[3]),
        ENGINE[words[2]],
        0,
    )
    send(fe.MSG_CODE_COMMIT, fixed)


def edit(words):
    op, xpath, path, where = words[1:5]
    xdata = xpath.encode("utf-8") + b"\x00"
    with open(path, encoding="utf-8") as data:
        tail = xdata + data.read().encode("utf-8") + b"\x00"
    running = where == "running"
    fixed = struct.pack(
        fe.MSG_FMT_EDIT,
        fe.MSG_FORMAT_JSON,
        fe.EDIT_FLAG_IMPLICIT_COMMIT if running else 0,
        fe.RUNNING_DS if running else fe.CANDIDATE_DS,
        fe.EDIT_OPS[op],
    )
    send(fe.MSG_CODE_EDIT, fixed, tail, len(xdata))


for line in sys.stdin:
    words = line.split()
    if words[0] == "quit":
        sess.close()
        break
    if words[0] == "id":
        print("ID %d" % sess.sess_id, flush=True)
        continue
    if words[0] in ("lock", "unlock"):
        lock(words, words[0] == "lock")
    elif words[0] in ("commit", "send-commit"):
        commit(words)
    elif words[0] in ("edit", "send-edit"):
        edit(words)
    if words[0].startswith("send-"):
        print("SENT", flush=True)
    else:
        print(answer(), flush=True)
"""


class Client:
    "A native frontend session in a router, driven by commands."

    def __init__(self, router):
        script = topotest.get_file(CLIENT)
        self.proc = router.net.popen(
            ["python3", script, os.path.dirname(CWD)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        self.id = int(self.do("id").split()[1])

    def send(self, command):
        logger.info("client: %s", command)
        self.proc.stdin.write(command + "\n")
        self.proc.stdin.flush()

    def answer(self, timeout=60):
        ready, _, _ = select.select([self.proc.stdout], [], [], timeout)
        assert ready, "no answer within %d s" % timeout
        line = self.proc.stdout.readline().strip()
        logger.info("client answer: %s", line)
        assert line, "the client ended"
        return line

    def do(self, command):
        self.send(command)
        return self.answer()

    def ok(self, command):
        line = self.do(command)
        assert line == "OK", "%s: %s" % (command, line)

    def refused(self, command, text):
        line = self.do(command)
        assert line.startswith("REFUSED ") and line.endswith(text), "%s: %s" % (
            command,
            line,
        )

    def quit(self):
        if self.proc.poll() is None:
            self.send("quit")
            self.proc.stdin.close()
            self.proc.wait(timeout=30)

    def kill(self):
        self.proc.kill()
        self.proc.wait()


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    tgen.start_router()
    r1.vtysh_cmd("configure terminal\n" + sid_text(BASE))
    wait(lambda: None if BASE in running(r1) else "no %s" % BASE, "the base SID")
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def running(router):
    "The routing tree of mgmtd's running datastore, as JSON text."
    return json.dumps(datastore(router, "running", ROUTING))


def proposal(router, prefix):
    """A file with the routing tree of running with the base SID renamed
    to prefix alone: a merge of it at the root adds that SID, which
    concerns staticd only."""
    tree = datastore(router, "running", ROUTING)
    proto = tree["frr-routing:routing"]["control-plane-protocols"][
        "control-plane-protocol"
    ][0]
    sids = proto["frr-staticd:staticd"]["segment-routing"]["srv6"]["static-sids"]
    entry = copy.deepcopy([e for e in sids["sid"] if e["sid"] == BASE][0])
    entry["sid"] = prefix
    sids["sid"] = [entry]
    path = os.path.join(router.gearlogdir, "lock-%s.json" % prefix.split("/")[0])
    with open(path, "w", encoding="utf-8") as out:
        json.dump(tree, out)
    return path


def op_txn(router):
    "The transaction that holds running, 0 when none does."
    out = router.vtysh_cmd("show mgmt datastore running")
    ids = [int(t) for t in re.findall(r"Txn-ID: (\d+)", out)]
    assert ids, out
    return max(ids)


def validation_held(router):
    "A check for wait(): staticd keeps a CFG_REQ (None), else why not."
    state = apply_state(router, "staticd")
    return None if state.get("validateHeld") else "staticd keeps none: %s" % state


def first_config(router, daemon):
    "A check for wait(): daemon is connected and has its first configuration."
    state = apply_state(router, daemon)
    if state.get("connected") and state.get("initialConfig"):
        return None
    return "%s has no first configuration: %s" % (daemon, state)


class HeldCommit:
    """A command of the legacy CLI that adds prefix, committed by vtysh,
    whose CFG_REQ staticd keeps until release(). daemon: the one daemon
    the vtysh talks to, else all of them."""

    def __init__(self, router, prefix, daemon=None):
        self.router = router
        self.prefix = prefix
        hook(router, "staticd", HOLD_VALIDATE)
        self.proc = router.net.popen(
            ["vtysh"]
            + (["-d", daemon] if daemon else [])
            + [
                "-c",
                "configure terminal",
            ]
            + [word for line in sid_lines(prefix) for word in ("-c", line)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        wait(lambda: validation_held(router), "staticd did not keep the commit")
        self.txn = op_txn(router)
        assert self.txn, "no transaction holds running"

    def release(self):
        hook(self.router, "staticd", RELEASE_VALIDATE)
        out, _ = self.proc.communicate(timeout=60)
        logger.info("held commit ended %s: %s", self.proc.returncode, out)
        assert self.proc.returncode == 0, out
        wait(
            lambda: None if self.prefix in running(self.router) else "not applied",
            "the held commit after its release",
        )


def lock_text(engine, ds, session, txn):
    return (
        "Lock of the %s-cli already taken on datastore %s by session: %d txn-id: %d"
        % (
            engine,
            ds,
            session,
            txn,
        )
    )


def test_lock_and_unlock_between_sessions(tgen):
    """A second LOCK by the holder succeeds, another session's LOCK and
    UNLOCK are refused naming the holder, an UNLOCK of a free part
    succeeds, the engines are apart."""
    r1 = tgen.gears["r1"]
    a, b = Client(r1), Client(r1)
    try:
        a.ok("lock candidate legacy")
        a.ok("lock candidate legacy")
        b.refused("lock candidate legacy", lock_text("legacy", "candidate", a.id, 0))
        b.refused(
            "unlock candidate legacy",
            "Unlock of the legacy-cli on datastore candidate refused: session %d holds it"
            % a.id,
        )
        assert lock_holder(r1, "candidate") == a.id
        b.ok("unlock running legacy")
        b.ok("lock candidate md")
        assert lock_holder(r1, "candidate", "md-cli") == b.id
        a.refused("lock candidate md", lock_text("md", "candidate", b.id, 0))
        a.ok("unlock candidate legacy")
        assert lock_holder(r1, "candidate") is None
        a.ok("unlock candidate legacy")
        b.ok("unlock candidate md")
    finally:
        a.quit()
        b.quit()
    mgmtd_sound(r1)


def test_commit_needs_the_locks(tgen):
    """A COMMIT needs the session's lock of the candidate, an apply and an
    abort that of running too."""
    r1 = tgen.gears["r1"]
    a = Client(r1)
    source = "source not locked by session-id: %d on '" % a.id
    target = "target not locked for apply/abort by session-id: %d on '" % a.id
    try:
        line = a.do("commit apply legacy 0")
        assert source in line, line
        line = a.do("commit validate legacy 0")
        assert source in line, line
        a.ok("lock candidate legacy")
        a.ok("commit validate legacy 0")
        line = a.do("commit apply legacy 0")
        assert target in line, line
        line = a.do("commit abort legacy 0")
        assert target in line, line
        line = a.do("commit validate md 0")
        assert source in line, line
        a.ok("lock running legacy")
        a.ok("commit apply legacy 0")
        a.ok("commit abort legacy 0")
    finally:
        a.quit()
    assert lock_holder(r1, "candidate") is None
    assert lock_holder(r1, "running") is None
    mgmtd_sound(r1)


def test_answers_during_another_sessions_commit(tgen):
    """While a vtysh command's commit runs, another session can lock no
    part, commit nothing and make no edit: the refusals name the commit's
    transaction, or the vty session that holds the legacy parts."""
    r1 = tgen.gears["r1"]
    commit = HeldCommit(r1, "fcbb:bbbb:1:fe61::/64")
    b = Client(r1)
    try:
        vty = lock_holder(r1, "candidate")
        assert vty, "the vty session holds no lock of the candidate"
        assert lock_holder(r1, "running") == vty
        t = commit.txn
        b.refused("lock candidate legacy", lock_text("legacy", "candidate", vty, t))
        b.refused("lock running legacy", lock_text("legacy", "running", vty, t))
        b.refused("lock candidate md", lock_text("md", "candidate", 0, t))
        b.refused("lock running md", lock_text("md", "running", 0, t))
        b.ok("unlock candidate md")
        b.refused(
            "unlock candidate legacy",
            "Unlock of the legacy-cli on datastore candidate refused: session %d holds it"
            % vty,
        )
        b.refused(
            "commit validate legacy 0",
            "source/target datastore is locked by another transaction txn-id: %d" % t,
        )
        data = proposal(r1, "fcbb:bbbb:1:fe62::/64")
        b.refused(
            "edit merge / %s running" % data,
            "datastores are locked by another transaction txn-id: %d" % t,
        )
        b.refused(
            "edit merge / %s candidate" % data,
            "Candidate DS is locked by another session",
        )
    finally:
        commit.release()
    try:
        b.ok("lock candidate legacy")
        b.ok("lock running md")
    finally:
        b.quit()
    mgmtd_sound(r1)


def test_answers_during_the_sessions_own_commit(tgen):
    """While a session's own commit runs, it may unlock what it holds but
    lock nothing more and commit nothing else: the refusals name its own
    transaction."""
    r1 = tgen.gears["r1"]
    prefix = "fcbb:bbbb:1:fe63::/64"
    data = proposal(r1, prefix)
    a = Client(r1)
    try:
        a.ok("lock candidate legacy")
        a.ok("lock running legacy")
        a.ok("edit merge / %s candidate" % data)
        hook(r1, "staticd", HOLD_VALIDATE)
        assert a.do("send-commit apply legacy 0") == "SENT"
        wait(lambda: validation_held(r1), "staticd did not keep the commit")
        t = op_txn(r1)
        assert t
        a.refused("lock candidate md", lock_text("md", "candidate", 0, t))
        a.ok("lock candidate legacy")
        a.refused(
            "commit validate legacy 0",
            "source/target datastore is locked by another transaction txn-id: %d" % t,
        )
        a.refused(
            "edit merge / %s running" % data,
            "datastores are locked by another transaction txn-id: %d" % t,
        )
        a.ok("unlock running md")
        a.ok("unlock running legacy")
        # no session holds running, the commit holds every part
        assert lock_holder(r1, "running") == 0
        hook(r1, "staticd", RELEASE_VALIDATE)
        assert a.do("answer") == "OK"
    finally:
        hook(r1, "staticd", RELEASE_VALIDATE)
        a.quit()
    assert prefix in running(r1)
    mgmtd_sound(r1)


def restart_held(router, daemons):
    """Stop daemons and start them again, each keeps the apply of its first
    configuration: both read running at once."""
    router.net.killRouterDaemons(daemons)
    with backend_init_held(router):
        error = router.net.startRouterDaemons(daemons, replay_config=False)
        assert error == "", "starting %s: %s" % (daemons, error)
        for daemon in daemons:

            def connected():
                state = apply_state(router, daemon)
                return None if state.get("connected") else "%s: %s" % (daemon, state)

            wait(connected, "%s after its start" % daemon)
            hook(router, daemon, HOLD)
    for daemon in daemons:
        wait(lambda: held(router, daemon), "%s keeps its first configuration" % daemon)


def test_first_configurations_exclude_commits(tgen):
    """zebra and staticd apply their first configurations at once: every
    commit kind, a committing edit, a LOCK and an UNLOCK of running are
    refused as busy until the last of them is done, a LOCK of the
    candidate is not."""
    r1 = tgen.gears["r1"]
    restart_held(r1, ["zebra", "staticd"])
    a = Client(r1)
    data = proposal(r1, "fcbb:bbbb:1:fe64::/64")
    try:
        for done in (None, "zebra"):
            if done:
                hook(r1, done, RELEASE)
                wait(lambda: first_config(r1, done), "%s after the release" % done)
            assert lock_holder(r1, "running") == 0
            a.ok("lock candidate legacy")
            a.refused(
                "lock running legacy",
                "Lock of the legacy-cli on datastore running %s" % INIT,
            )
            a.refused(
                "lock running md", "Lock of the md-cli on datastore running %s" % INIT
            )
            a.refused(
                "unlock running legacy",
                "Unlock of the legacy-cli on datastore running refused: mgmtd holds it",
            )
            a.refused("commit validate legacy 0", INIT_COMMIT)
            a.refused("commit apply legacy 1", INIT_COMMIT)
            a.refused("edit merge / %s running" % data, INIT_COMMIT)
            a.ok("unlock candidate legacy")
        hook(r1, "staticd", RELEASE)
        wait(lambda: first_config(r1, "staticd"), "staticd after the release")
        assert lock_holder(r1, "running") is None
        a.ok("lock candidate legacy")
        a.ok("commit validate legacy 0")
        a.ok("lock running legacy")
        a.ok("unlock running legacy")
        a.ok("unlock candidate legacy")
    finally:
        for daemon in ("zebra", "staticd"):
            hook(r1, daemon, RELEASE)
        a.quit()
    mgmtd_sound(r1)


def test_commit_holds_back_a_first_configuration(tgen):
    """While a commit for staticd runs, zebra's first configuration waits,
    it comes when the commit ends."""
    r1 = tgen.gears["r1"]
    # a vtysh that talks to mgmtd alone: zebra, restarted below, is no
    # daemon of its configuration, whose loss would end it
    commit = HeldCommit(r1, "fcbb:bbbb:1:fe65::/64", daemon="mgmtd")
    try:
        r1.net.killRouterDaemons(["zebra"])
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert error == "", "starting zebra: %s" % error

        def connected():
            state = apply_state(r1, "zebra")
            return None if state.get("connected") else "zebra: %s" % state

        wait(connected, "zebra after its start")
        log = os.path.join(r1.gearlogdir, "mgmtd.log")

        def retried():
            with open(log, encoding="utf-8", errors="replace") as text:
                found = "for init config of BE client 'zebra' will retry" in text.read()
            return None if found else "mgmtd did not hold zebra back"

        wait(retried, "zebra's first configuration during the commit")
        assert not apply_state(r1, "zebra").get("initialConfig")
        assert op_txn(r1) == commit.txn
    finally:
        commit.release()
    wait(lambda: first_config(r1, "zebra"), "zebra after the commit")
    mgmtd_sound(r1)


def test_session_end_frees_its_locks(tgen):
    """A session that ends without a word frees every part it holds, also
    while its own commit runs on: the commit still holds the others back
    and is applied when staticd is released."""
    r1 = tgen.gears["r1"]
    a = Client(r1)
    a.ok("lock candidate legacy")
    a.ok("lock running md")
    a.kill()
    wait(
        lambda: None
        if lock_holder(r1, "candidate") is None
        and lock_holder(r1, "running", "md-cli") is None
        else "still held",
        "the parts after the session went",
    )

    prefix = "fcbb:bbbb:1:fe66::/64"
    data = proposal(r1, prefix)
    a, b = Client(r1), Client(r1)
    try:
        a.ok("lock candidate legacy")
        a.ok("lock running legacy")
        a.ok("edit merge / %s candidate" % data)
        hook(r1, "staticd", HOLD_VALIDATE)
        assert a.do("send-commit apply legacy 0") == "SENT"
        wait(lambda: validation_held(r1), "staticd did not keep the commit")
        t = op_txn(r1)
        a.kill()
        wait(
            lambda: None if lock_holder(r1, "candidate") == 0 else "still held",
            "the candidate after the session went",
        )
        # no session holds them, the commit runs on and holds every part
        assert lock_holder(r1, "running") == 0
        b.refused("lock candidate legacy", lock_text("legacy", "candidate", 0, t))
        hook(r1, "staticd", RELEASE_VALIDATE)
        wait(lambda: None if prefix in running(r1) else "not applied", "the commit")
        b.ok("lock candidate legacy")
    finally:
        hook(r1, "staticd", RELEASE_VALIDATE)
        b.quit()
    mgmtd_sound(r1)


def test_mgmtd_ends_with_locks_held(tgen):
    """mgmtd ends on SIGTERM while sessions hold parts of both datastores
    and a session's commit is open. Last: mgmtd does not start again."""
    r1 = tgen.gears["r1"]
    a, b = Client(r1), Client(r1)
    a.ok("lock running md")
    data = proposal(r1, "fcbb:bbbb:1:fe67::/64")
    b.ok("lock candidate legacy")
    b.ok("lock running legacy")
    b.ok("edit merge / %s candidate" % data)
    hook(r1, "staticd", HOLD_VALIDATE)
    assert b.do("send-commit apply legacy 1") == "SENT"
    wait(lambda: validation_held(r1), "staticd did not keep the commit")
    mgmtd = [p for name, p in r1.net.listDaemons() if name == "mgmtd"]
    assert len(mgmtd) == 1, "mgmtd: %s" % mgmtd
    assert mgmtd[0].signal(signal.SIGTERM), "mgmtd ended before SIGTERM"
    assert mgmtd[0].wait(30), "mgmtd did not end within 30 s of SIGTERM"
    r1.net.daemonsEndedByTest(["mgmtd"])
    for client in (a, b):
        client.kill()
    reports = mgmtd_asan_reports(r1)
    assert not reports, "AddressSanitizer on mgmtd:\n%s" % reports[:4000]


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
