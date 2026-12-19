#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An edit of the candidate while a commit runs whose session went.

A native session edits running at the root with a SID and the bridge domain T1,
committed at once: the commit covers both engines. staticd keeps it
before its validation, and the session's connection closes. mgmtd frees
the session and its locks, the commit runs on. Then another session edits
the candidate of an engine the commit covers: a global MD-CLI session the
model-driven part, or a native session the legacy part. Last, staticd
validates the commit: it applies, or with a path to an IPv4 next hop on
the base SID staticd refuses it.

The commit still holds what it commits until it ends: the edit is refused
at once, with the MD-CLI's text when the MD-CLI edits. An edit that was
taken would be erased by the end of the commit, the applied one copying
what it committed over the candidate, the refused one putting back the
candidate from before the commit. Each test asserts the editor's answer,
the candidate and running.
"""

import os
import sys

import pytest
from lib.fe_session import NativeSession, session_gone, transactions
from lib.md_cli import terminal
from lib.mgmt_apply_order import wait
from lib.mgmt_edit import rejections
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lock_lib import (
    CANDIDATE_HELD,
    RELEASE_AND_END,
    ROUTING,
    contents,
    hold_validation,
    vpls,
    merged,
    names,
    names_in,
    no_transaction,
    refused_sid_data,
    release_validation,
    reset,
    sid_data,
    routing,
    services_data,
    validation_held,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]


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


def commit_of_a_lost_session(node, outcome, sid):
    """A native session commits the SID (outcome "apply") or a path to an
    IPv4 next hop on the base SID (outcome "refuse"), with the bridge domain T1,
    staticd keeps the commit before its validation and the session's
    connection closes. Returns when mgmtd freed the session and the commit
    still runs."""
    data = sid_data(node, sid) if outcome == "apply" else refused_sid_data(node)
    hold_validation(node)
    session = NativeSession(node, "committer")
    try:
        req = session.edit(
            "merge", "/", merged(data, services_data("T1")), "running", commit=True
        )
        wait(lambda: validation_held(node), "staticd did not keep the commit")
        assert session.answer(req) is None, "the commit was answered during the hold"
        session.drop()
    finally:
        session.stop()
    wait(
        lambda: session_gone(node, session.session_id),
        "mgmtd kept the session after its connection closed",
    )
    assert transactions(node) == 1, "the commit did not run on without its session"


def commit_result(node, outcome, sid):
    "running holds what the commit of a lost session was to apply, or nothing of it."
    if outcome == "apply":
        assert names(node) == ["T1"], names(node)
        assert sid in routing(node), routing(node)
    else:
        assert names(node) == [], "the refused commit applied T1: %s" % names(node)
        assert '"next-hop": "10.10.10.1"' not in routing(node), routing(node)


def md_edit_during_lost_commit(tgen, outcome, sid):
    r1 = tgen.gears["r1"]
    try:
        commit_of_a_lost_session(r1, outcome, sid)
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config global"},
                {"send": vpls("T2")},
                {"shell": RELEASE_AND_END},
                contents("candidate"),
                contents("running"),
                {"send": "discard"},
                {"send": "quit-config"},
            ],
        )
        assert "ended" in res[3], "the commit did not end: " + res[3]
        commit_result(r1, outcome, sid)
        taken = not rejections(res[2])
        candidate = names_in(res[4])
        assert not taken or "T2" in candidate, (
            "the MD-CLI edit was taken during the commit and its end erased it: "
            "candidate %s\n%s" % (candidate, res[2])
        )
        assert not taken, "the MD-CLI edit was taken during the commit:\n" + res[2]
        assert CANDIDATE_HELD in res[2], res[2]
        assert "T2" not in names_in(res[5]), res[5]
    finally:
        release_validation(r1)
        wait(lambda: no_transaction(r1), "the commit did not end")
        reset(r1, [sid])


def test_md_edit_during_applied_commit_of_lost_session(tgen):
    "The commit applies after the MD-CLI edited."
    md_edit_during_lost_commit(tgen, "apply", "fcbb:bbbb:1:fe11::/64")


def test_md_edit_during_refused_commit_of_lost_session(tgen):
    "staticd refuses the commit after the MD-CLI edited."
    md_edit_during_lost_commit(tgen, "refuse", "fcbb:bbbb:1:fe12::/64")


def native_edit_during_lost_commit(tgen, outcome, sid, edited):
    r1 = tgen.gears["r1"]
    editor = None
    try:
        commit_of_a_lost_session(r1, outcome, sid)
        editor = NativeSession(r1, "editor")
        req = editor.edit("merge", ROUTING, sid_data(r1, edited))
        answer = editor.wait_answer(req, "the edit during the commit got no answer")
        hold = transactions(r1)
        release_validation(r1)
        wait(lambda: no_transaction(r1), "the commit did not end")
        assert hold == 1, "the commit ended before the release: %d" % hold
        commit_result(r1, outcome, sid)
        taken = answer["code"] == "edit"
        candidate = routing(r1, "candidate")
        assert not taken or edited in candidate, (
            "the native edit was taken during the commit (%s) and its end erased it: "
            "candidate %s" % (answer, candidate)
        )
        assert not taken, "the native edit was taken during the commit: %s" % answer
        assert edited not in routing(r1), routing(r1)
        editor.close()
    finally:
        if editor:
            editor.stop()
        release_validation(r1)
        wait(lambda: no_transaction(r1), "the commit did not end")
        reset(r1, [sid])


def test_native_edit_during_applied_commit_of_lost_session(tgen):
    "The commit applies after a native session edited the legacy candidate."
    native_edit_during_lost_commit(
        tgen, "apply", "fcbb:bbbb:1:fe13::/64", "fcbb:bbbb:1:fe14::/64"
    )


def test_native_edit_during_refused_commit_of_lost_session(tgen):
    "staticd refuses the commit after a native session edited the legacy candidate."
    native_edit_during_lost_commit(
        tgen, "refuse", "fcbb:bbbb:1:fe15::/64", "fcbb:bbbb:1:fe16::/64"
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
