#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Well-formed messages of a frontend or a backend that mgmtd cannot carry
out. mgmtd refuses them, answers a frontend with an error, drops a
backend's message, and runs on: nothing such a message holds may abort it.

Frontend (lib/fe_client.py):
- An UNLOCK of a datastore part that another session holds, or that mgmtd
  holds for the first configuration of a backend: refused, the holder
  keeps it.
- A message with the session-id of another client's session: refused,
  that session keeps what it holds.
- The answers that stay: an UNLOCK of a free part and a repeated LOCK by
  the holder succeed.

Backend (lib/be_raw_client.py, a backend of its own name):
- a TXN_REPLY, which mgmtd never asks for;
- a NOTIFY of the root "/";
- a NOTIFY whose data does not parse, to a session that takes another
  format than the one it was sent in.

The runners build with AddressSanitizer: every test asserts that mgmtd
runs and reported nothing.
"""

import os
import subprocess

import pytest
from lib.mgmt_apply_order import apply_state, hook, wait
from lib.mgmt_edit import FE_CLIENT, backend_init_held, lock_holder, mgmtd_sound
from lib.static_sids import sid_text
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))
BE_CLIENT = os.path.join(os.path.dirname(FE_CLIENT), "be_raw_client.py")
HOLD_VALIDATE = "mgmt backend test hold-validate"
RELEASE_VALIDATE = "mgmt backend test release-validate"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    tgen.start_router()
    r1.vtysh_cmd("configure terminal\n" + sid_text("fcbb:bbbb:1:fe50::/64"))
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


class Holder:
    "A native client that holds the lock of the legacy CLI on a datastore."

    def __init__(self, router, datastore, relock=False):
        cmd = [FE_CLIENT, "--hold-lock", datastore]
        if relock:
            cmd.append("--relock")
        self.proc = router.net.popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        line = self.proc.stdout.readline().split()
        assert line[:1] == ["LOCKED"], "the holder: %s" % line
        self.session_id = int(line[1])
        if relock:
            line = self.proc.stdout.readline().split()
            assert line == ["RELOCKED"], "the holder's second LOCK: %s" % line

    def end(self):
        "End the holder: communicate() closes its stdin."
        out, _ = self.proc.communicate(timeout=30)
        logger.info("holder ended %s: %s", self.proc.returncode, out)


def fe_client(router, *args):
    "Run fe_client with args: (exit status, output)."
    proc = router.net.popen(
        [FE_CLIENT] + list(args),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    out, _ = proc.communicate(timeout=60)
    logger.info("fe_client %s: %d\n%s", args, proc.returncode, out)
    return proc.returncode, out


def be_client(router, *args):
    "Run be_raw_client with args, which must send its message."
    proc = router.net.popen(
        [BE_CLIENT] + list(args),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    out, _ = proc.communicate(timeout=60)
    logger.info("be_raw_client %s: %d\n%s", args, proc.returncode, out)
    assert proc.returncode == 0 and "SENT" in out, out


def backend_gone(router, name):
    "A check for wait(): mgmtd has no backend adapter named name."
    if mgmtd_dead(router):
        return None
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return "%s is a backend: %s" % (name, out) if name in out else None


def mgmtd_dead(router):
    "mgmtd ended (with a report of AddressSanitizer, mgmtd_sound() shows it)."
    return "mgmtd" in router.daemons_not_running()


def test_unlock_of_another_sessions_lock(tgen):
    """An UNLOCK of the candidate that another session holds is refused,
    the holder keeps it."""
    r1 = tgen.gears["r1"]
    holder = Holder(r1, "candidate")
    try:
        status, out = fe_client(r1, "--unlock", "candidate")
        mgmtd_sound(r1)
        assert status == 3 and "REFUSED" in out, out
        assert lock_holder(r1, "candidate") == holder.session_id
    finally:
        holder.end()
    wait(
        lambda: None if lock_holder(r1, "candidate") is None else "still held",
        "the candidate after its holder went",
    )


def test_message_with_another_clients_session_id(tgen):
    """An UNLOCK that names the session of another client is refused, that
    session keeps its lock."""
    r1 = tgen.gears["r1"]
    holder = Holder(r1, "candidate")
    try:
        status, out = fe_client(
            r1, "--unlock", "candidate", "--refer-id", str(holder.session_id)
        )
        mgmtd_sound(r1)
        assert status == 3 and "REFUSED" in out, out
        assert lock_holder(r1, "candidate") == holder.session_id
    finally:
        holder.end()


def test_unlock_of_running_held_for_a_first_configuration(tgen):
    """While staticd validates its first configuration, mgmtd holds
    running for it: an UNLOCK of running is refused and mgmtd keeps it."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["staticd"])
    with backend_init_held(r1):
        error = r1.net.startRouterDaemons(["staticd"], replay_config=False)
        assert error == "", "starting staticd: %s" % error

        def connected():
            state = apply_state(r1, "staticd")
            return None if state.get("connected") else "not connected: %s" % state

        wait(connected, "staticd after its start")
        hook(r1, "staticd", HOLD_VALIDATE)

    def held():
        state = apply_state(r1, "staticd")
        return None if state.get("validateHeld") else "nothing held: %s" % state

    wait(held, "staticd did not keep its first configuration")
    try:
        assert lock_holder(r1, "running") == 0
        status, out = fe_client(r1, "--unlock", "running")
        mgmtd_sound(r1)
        assert status == 3 and "REFUSED" in out, out
        assert lock_holder(r1, "running") == 0
    finally:
        hook(r1, "staticd", RELEASE_VALIDATE)

    def first_config():
        state = apply_state(r1, "staticd")
        return None if state.get("initialConfig") else "no first config: %s" % state

    wait(first_config, "staticd after the release")
    assert lock_holder(r1, "running") is None


def test_answers_that_stay(tgen):
    """An UNLOCK of a free part succeeds, and so does a second LOCK by the
    session that holds the part already."""
    r1 = tgen.gears["r1"]
    assert lock_holder(r1, "candidate") is None
    status, out = fe_client(r1, "--unlock", "candidate")
    assert status == 0 and "UNLOCKED" in out, out
    holder = Holder(r1, "running", relock=True)
    try:
        assert lock_holder(r1, "running") == holder.session_id
    finally:
        holder.end()
    mgmtd_sound(r1)


def test_backend_txn_reply(tgen):
    "A backend sends a TXN_REPLY: mgmtd drops the backend and runs on."
    r1 = tgen.gears["r1"]
    be_client(r1, "--name", "test-txn-reply", "--txn-reply")
    wait(lambda: backend_gone(r1, "test-txn-reply"), "the backend")
    mgmtd_sound(r1)


def test_backend_notify_of_the_root(tgen):
    "A backend sends a NOTIFY of the root: mgmtd drops it and runs on."
    r1 = tgen.gears["r1"]
    be_client(r1, "--name", "test-notify-root", "--notify", "/")
    wait(lambda: backend_gone(r1, "test-notify-root"), "the backend")
    mgmtd_sound(r1)


def test_backend_notify_that_does_not_parse(tgen):
    """A backend sends a NOTIFY in XML that does not parse to a session that
    takes JSON: mgmtd drops it and runs on, the session stays."""
    r1 = tgen.gears["r1"]
    holder = Holder(r1, "candidate")
    try:
        be_client(
            r1,
            "--name",
            "test-notify-garbage",
            "--notify",
            "/frr-routing:routing",
            "--notify-format",
            "xml",
            "--notify-data",
            "<lib xmlns='urn:frr' <<",
            "--refer-id",
            str(holder.session_id),
        )
        wait(lambda: backend_gone(r1, "test-notify-garbage"), "the backend")
        mgmtd_sound(r1)
        assert lock_holder(r1, "candidate") == holder.session_id
    finally:
        holder.end()
