#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the session whose commit runs may still do to the candidate.

A native session holds the locks of both engines on candidate and running,
and commits. staticd keeps the commit before its validation (`mgmt backend
test hold-validate`), so the commit runs as long as the test wants:

- the session releases its lock of the model-driven candidate (UNLOCK)
  and a global MD-CLI session edits it: the release does not give away
  what the commit holds, the edit is refused at once;
- the session edits the candidate itself: the edit is refused at once,
  with an answer. One that was taken would be erased by the end of the
  commit, which copies what it committed over the candidate.

Each test asserts the editor's answer, the candidate and running.
"""

import json
import os
import sys

import pytest
from lib.fe_session import NativeSession, transactions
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
    l3vpn,
    merged,
    names,
    names_in,
    no_transaction,
    release_validation,
    reset,
    route_data,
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


def lock_all(session):
    "The session takes the locks of both engines on candidate and running."
    for name in ("candidate", "running"):
        for engine in ("legacy", "md"):
            req = session.lock(name, engine)
            session.ok(req, "lock", "lock %s %s" % (name, engine))


def test_md_edit_after_unlock_during_own_commit(tgen):
    """The committing session releases its lock of the model-driven
    candidate during its commit, a global MD-CLI session then edits: the
    edit is refused, the commit applies T1 and the route."""
    r1 = tgen.gears["r1"]
    route = "198.51.100.21/32"
    session = NativeSession(r1, "holder")
    try:
        lock_all(session)
        hold_validation(r1)
        req = session.edit(
            "merge",
            "/",
            merged(route_data(r1, route), services_data("T1")),
            "running",
            commit=True,
        )
        wait(lambda: validation_held(r1), "staticd did not keep the commit")
        unlock = session.lock("candidate", "md", on=False)
        session.ok(unlock, "lock", "the session's UNLOCK of its own lock")
        assert session.answer(req) is None, "the commit was answered during the hold"
        assert transactions(r1) == 1
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config global"},
                {"send": l3vpn("T2")},
                {"shell": RELEASE_AND_END},
                contents("candidate"),
                contents("running"),
                {"send": "discard"},
                {"send": "quit-config"},
            ],
        )
        assert "ended" in res[3], "the commit did not end: " + res[3]
        answer = session.ok(req, "edit", "the commit of the holder")
        assert answer["changed"], answer
        assert names(r1) == ["T1"] and route in routing(r1)
        taken = not rejections(res[2])
        candidate = names_in(res[4])
        assert not taken or "T2" in candidate, (
            "the MD-CLI edit was taken after the UNLOCK and the end of the commit "
            "erased it: candidate %s\n%s" % (candidate, res[2])
        )
        assert not taken, "the MD-CLI edit was taken during the commit:\n" + res[2]
        assert CANDIDATE_HELD in res[2], res[2]
        assert "T2" not in names_in(res[5]), res[5]
        session.close()
    finally:
        session.stop()
        release_validation(r1)
        wait(lambda: no_transaction(r1), "the commit did not end")
        reset(r1, [route])


def test_holder_edit_during_own_commit(tgen):
    """The session holds the legacy locks, stages a route, commits it and
    edits a second route into the candidate while staticd keeps the commit:
    the edit is answered at once with a refusal, the commit applies the
    first route, the second is in neither datastore."""
    r1 = tgen.gears["r1"]
    first, second = "198.51.100.22/32", "198.51.100.23/32"
    session = NativeSession(r1, "holder")
    try:
        for name in ("candidate", "running"):
            session.ok(session.lock(name, "legacy"), "lock", "lock " + name)
        staged = session.edit("merge", ROUTING, route_data(r1, first))
        session.ok(staged, "edit", "stage the first route")
        hold_validation(r1)
        commit = session.commit("apply")
        wait(lambda: validation_held(r1), "staticd did not keep the commit")

        edit = session.edit("merge", ROUTING, route_data(r1, second))
        wait(
            lambda: None
            if session.answer(edit) or second in routing(r1, "candidate")
            else "neither an answer nor a change",
            "the edit during the commit did nothing",
        )
        answer = session.answer(edit)
        assert answer is not None, (
            "the holder's edit during its own commit changed the candidate "
            "and got no answer: candidate %s" % routing(r1, "candidate")
        )
        assert answer["code"] == "error", (
            "the holder's edit during its own commit was taken: %s" % answer
        )
        assert session.answer(commit) is None, "the commit ended during the hold"
        release_validation(r1)
        session.ok(commit, "commit", "the commit after the release")
        assert first in routing(r1), routing(r1)
        for name in ("candidate", "running"):
            tree = routing(r1, name)
            assert second not in tree, "the refused edit is in %s: %s" % (name, tree)
        assert json.loads(routing(r1, "candidate")) == json.loads(routing(r1))
        session.close()
    finally:
        session.stop()
        release_validation(r1)
        wait(lambda: no_transaction(r1), "the commit did not end")
        reset(r1, [first])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
