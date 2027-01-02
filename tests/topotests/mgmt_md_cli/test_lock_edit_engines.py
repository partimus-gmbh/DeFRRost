#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Edits whose reach differs from the lock they hold.

- A native edit at a top-level path of the legacy CLI (/frr-routing:routing)
  whose data also holds frr-services, a sibling of the model-driven engine.
  mgmtd locks the engine of the path and merges every sibling the data
  holds. While another session holds the model-driven candidate, the edit
  is refused whole and changes neither engine of the candidate.
- A classic line on mgmtd's vty, which commits each line at once, also
  after XFRR_start_configuration, while a native session holds the legacy
  candidate. The line is refused and names the holder: it does not change
  the candidate the holder commits next.
"""

import os
import sys

import pytest
from lib.fe_session import NativeSession
from lib.md_cli import terminal
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lock_lib import (
    ROUTING,
    contents,
    merged,
    names,
    reset,
    sid_data,
    sid_steps,
    routing,
    services_data,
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


def test_legacy_path_edit_with_model_driven_sibling(tgen):
    """A native session holds the model-driven candidate. Another edits
    running at /frr-routing:routing with a SID and, as a sibling in its
    data, the bridge domain T9: the edit is refused, the candidate holds neither
    T9 nor the SID, running neither."""
    r1 = tgen.gears["r1"]
    sid = "fcbb:bbbb:1:fe31::/64"
    holder = NativeSession(r1, "holder")
    editor = None
    try:
        holder.ok(holder.lock("candidate", "md"), "lock", "lock the MD candidate")
        editor = NativeSession(r1, "editor")
        req = editor.edit(
            "merge",
            ROUTING,
            merged(sid_data(r1, sid), services_data("T9")),
            "running",
            commit=True,
        )
        answer = editor.wait_answer(req, "the edit got no answer")
        candidate = names(r1, "candidate")
        assert "T9" not in candidate, (
            "an edit at a legacy path changed the model-driven candidate "
            "another session holds: candidate %s, answer %s" % (candidate, answer)
        )
        assert answer["code"] == "error", "the edit was taken: %s" % answer
        for name in ("candidate", "running"):
            assert sid not in routing(r1, name), name
        assert names(r1) == []
        editor.close()
        holder.close()
    finally:
        holder.stop()
        if editor:
            editor.stop()
        reset(r1, [sid])


def test_classic_line_without_the_legacy_lock(tgen):
    """A native session holds the legacy locks. A vtysh enters the
    configuration mode and sends a SID after XFRR_start_configuration:
    mgmtd commits the line at once, so it is refused naming the holder,
    the candidate does not take the SID, and the holder's commit does not
    apply it."""
    r1 = tgen.gears["r1"]
    sid = "fcbb:bbbb:1:fe32::/64"
    holder = NativeSession(r1, "holder")
    try:
        for name in ("candidate", "running"):
            holder.ok(holder.lock(name, "legacy"), "lock", "lock " + name)
        res = terminal(
            r1,
            [
                {"send": "configure terminal"},
                {"send": "XFRR_start_configuration"},
            ]
            + sid_steps(sid)
            + [
                contents("candidate", ROUTING),
                {"send": "XFRR_end_configuration"},
                {"send": "end"},
            ],
        )
        batched = "".join(res[2:9])
        assert sid not in res[9], (
            "lines without the legacy lock changed the candidate "
            "the native session holds:\n%s\n%s" % (batched, res[9])
        )
        lines = [line for line in batched.splitlines() if line.startswith("%")]
        refusals = [line for line in lines if "WARNING" not in line]
        assert refusals, "the lines were not refused:\n" + batched
        assert (
            str(holder.session_id) in batched
        ), "the refusal does not name the holder %s:\n%s" % (holder.session_id, batched)
        holder.ok(holder.commit("apply"), "commit", "the holder's commit")
        assert sid not in routing(r1), "the holder's commit took the line along"
        holder.close()
    finally:
        holder.stop()
        reset(r1, [sid])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
