# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The order in which the backends of mgmtd apply one commit.

mgmtd sends the CFG_APPLY_REQ of a commit to every backend at once
(mgmtd/mgmt_txn_cfg.c, txn_cfg_send_cfg_apply()): which backend applies
first is up to the scheduler. deliver() makes it the test's choice with the
hidden test hook of every backend (lib/mgmt_be_client.c): `mgmt backend
test hold-apply` keeps the next apply until `mgmt backend test
release-apply`, and `mgmt backend test apply-state` tells whether an apply
is kept. mgmtd answers the commit when every backend replied to its apply,
so the answer comes after the last release.

mgmtd's timer of a commit (MGMTD_TXN_CFG_COMMIT_MAX_DELAY_SEC, 600 s) runs
on while an apply is held; a test releases within seconds.
"""

import contextlib
import json
import subprocess

from lib import topotest
from lib.mgmt_edit import vtysh_ok

HOLD = "mgmt backend test hold-apply"
RELEASE = "mgmt backend test release-apply"
STATE = "mgmt backend test apply-state"


def hook(router, daemon, command):
    "Run a command of the test hook in daemon: it must succeed. Returns the output."
    status, out, err = router.net.cmd_status(
        "vtysh -d %s -c '%s'" % (daemon, command), warn=False
    )
    vtysh_ok(router, "%s in %s" % (command, daemon), status, out + err)
    return out


def apply_state(router, daemon):
    "The state of the hook in daemon: {'hold': bool, 'held': bool[, 'heldTxnId': n]}."
    return json.loads(hook(router, daemon, STATE))


def held(router, daemon):
    "A check for run_and_expect(): daemon keeps an apply (None), else why not."
    state = apply_state(router, daemon)
    return None if state.get("held") else "%s keeps no apply: %s" % (daemon, state)


def wait(check, why):
    "check() answers None within 30 s, else the test fails with why and its answer."
    ok, result = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert ok, "%s: %s" % (why, result)


def commit_args(edits):
    """vtysh's arguments for one commit of edits in the MD-CLI, in an
    exclusive session, as lib/mgmt_edit.py writes an edit: edits is a list
    of (op, xpath, data)."""
    lines = ["/!md-cli", "edit-config exclusive"]
    for op, xpath, data in edits:
        lines.append(
            "edit %s %s %s" % (op, xpath, json.dumps(data, separators=(",", ":")))
        )
    lines += ["commit", "quit-config"]
    args = ["vtysh"]
    for line in lines:
        args += ["-c", line]
    return args


def applied(router, daemon, txn_id):
    "A check for run_and_expect(): daemon applied the transaction txn_id (None), else why not."
    state = apply_state(router, daemon)
    if state.get("appliedTxnId") == txn_id:
        return None
    return "%s did not apply txn %s: %s" % (daemon, txn_id, state)


@contextlib.contextmanager
def deliver(router, order, edits):
    """One commit of edits ((op, xpath, data) as for commit_args()) that the
    daemons of order apply in that order.

    order[0] applies at once. Every later daemon keeps the apply: the block
    starts when each of them holds it and order[0] applied the commit
    (the helper establishes the order itself, a caller that
    releases at once gets it too). Inside, the caller checks what each
    daemon runs with and calls the yielded release() to let the next held
    daemon of order apply; release() asserts first that the commit has not
    been answered, and returns when that daemon applied. After the block
    the daemons still held are released in order, and the commit must then
    end and succeed. On a failure anywhere, from the first hold on, every
    daemon not released yet is released, so the commit does not stay
    open."""
    # a daemon leaves pending only once its release went
    pending = []
    commit = None
    try:
        for daemon in order[1:]:
            pending.append(daemon)
            hook(router, daemon, HOLD)
        commit = router.net.popen(
            commit_args(edits),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        for daemon in pending:
            wait(lambda d=daemon: held(router, d), "the apply did not reach " + daemon)
        txn_id = apply_state(router, pending[0]).get("heldTxnId") if pending else None
        if txn_id is not None:
            wait(
                lambda: applied(router, order[0], txn_id),
                "%s did not apply the commit first" % order[0],
            )

        def release():
            assert pending, "no daemon of %s is held" % (order,)
            daemon = pending[0]
            why = "the commit was answered while %s kept its apply" % daemon
            assert commit.poll() is None, why
            hook(router, daemon, RELEASE)
            pending.pop(0)
            if txn_id is not None:
                wait(
                    lambda: applied(router, daemon, txn_id),
                    "%s did not apply at its release" % daemon,
                )

        yield release
        while pending:
            release()
    except BaseException:
        # no hold outlives the failed test, and the commit does not run on
        for daemon in pending:
            router.net.cmd_status("vtysh -d %s -c '%s'" % (daemon, RELEASE), warn=False)
        if commit is not None and commit.poll() is None:
            commit.kill()
        raise
    wait(
        lambda: None if commit.poll() is not None else "the commit runs on",
        "the commit did not end after the last release",
    )
    out = commit.communicate()[0]
    if isinstance(out, bytes):
        out = out.decode("utf-8", "replace")
    vtysh_ok(
        router,
        "the commit delivered in the order %s" % (order,),
        commit.returncode,
        out,
    )
    assert "error" not in out.lower(), out
