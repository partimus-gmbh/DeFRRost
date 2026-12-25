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
- A classic line batched with XFRR_start_configuration outside a file load,
  while a native session holds the legacy candidate. The line is refused
  and names the holder: it does not change the candidate the holder
  commits next.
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
    route_data,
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
    running at /frr-routing:routing with a route and, as a sibling in its
    data, the l3vpn T9: the edit is refused, the candidate holds neither
    T9 nor the route, running neither."""
    r1 = tgen.gears["r1"]
    route = "198.51.100.31/32"
    holder = NativeSession(r1, "holder")
    editor = None
    try:
        holder.ok(holder.lock("candidate", "md"), "lock", "lock the MD candidate")
        editor = NativeSession(r1, "editor")
        req = editor.edit(
            "merge",
            ROUTING,
            merged(route_data(r1, route), services_data("T9")),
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
            assert route not in routing(r1, name), name
        assert names(r1) == []
        editor.close()
        holder.close()
    finally:
        holder.stop()
        if editor:
            editor.stop()
        reset(r1, [route])


def test_classic_batch_without_the_legacy_lock(tgen):
    """A native session holds the legacy locks. A vtysh enters the
    configuration mode without file-lock and batches a route with
    XFRR_start_configuration: the line is refused naming the holder, the
    candidate does not take the route, and the holder's commit does not
    apply it."""
    r1 = tgen.gears["r1"]
    route = "198.51.100.32/32"
    holder = NativeSession(r1, "holder")
    try:
        for name in ("candidate", "running"):
            holder.ok(holder.lock(name, "legacy"), "lock", "lock " + name)
        res = terminal(
            r1,
            [
                {"send": "configure terminal"},
                {"send": "XFRR_start_configuration"},
                {"send": "ip route %s blackhole" % route},
                contents("candidate", ROUTING),
                {"send": "XFRR_end_configuration"},
                {"send": "end"},
            ],
        )
        assert route not in res[3], (
            "a batched line without the legacy lock changed the candidate "
            "the native session holds:\n%s\n%s" % (res[2], res[3])
        )
        lines = [line for line in res[2].splitlines() if line.startswith("%")]
        refusals = [line for line in lines if "WARNING" not in line]
        assert refusals, "the batched line was not refused:\n" + res[2]
        assert (
            str(holder.session_id) in res[2]
        ), "the refusal does not name the holder %s:\n%s" % (holder.session_id, res[2])
        holder.ok(holder.commit("apply"), "commit", "the holder's commit")
        assert route not in routing(r1), "the holder's commit took the line along"
        holder.close()
    finally:
        holder.stop()
        reset(r1, [route])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
