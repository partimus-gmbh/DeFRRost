#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
mgmtd's vtys reach mgmtd through a frontend connection inside mgmtd. When
that connection ends (`mgmt frontend test drop-connection`, at the end of
the vtys or at the end of mgmtd's adapter, as on an error of its socket),
every vty of mgmtd closes and its session ends. A vty that held something
ends it under its session, before the session is gone:

- a file load with a line staged and not committed: the line goes, running
  is back over the candidate, the load's hold of the datastores ends;
- the exclusive mode of the MD-CLI with a change not committed: the change
  goes, the exclusive lock ends.

mgmtd runs on, its vtys come back, and nothing of the two stays.
"""

import os
import subprocess
import sys

import pytest
from lib.mgmt_apply_order import wait
from lib.mgmt_edit import lock_holder, mgmtd_sound
from lib.topogen import Topogen
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.static_sids import SID_LINE, sid_header
from lock_lib import l3vpn, names, reset, routing

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

DROP = "mgmt frontend test drop-connection %s"
STAGED = "fcbb:bbbb:1:fe77::/64"
CELLS = [
    (ds, engine)
    for ds in ("candidate", "running")
    for engine in ("legacy-cli", "md-cli")
]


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


def reset_if_running(node):
    "reset() for a finally block: an ended mgmtd keeps the test's own failure."
    if "mgmtd" not in node.daemons_not_running():
        reset(node)


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def vtysh_session(router, args, lines):
    "A vtysh that reads lines from a pipe that stays open."
    proc = router.net.popen(
        ["vtysh"] + args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    proc.stdin.write("".join(line + "\n" for line in lines))
    proc.stdin.flush()
    return proc


def end_session(proc):
    try:
        out, _ = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    logger.info("session %s:\n%s", proc.returncode, out)


def mgmtd_answers(node):
    "A check for wait(): mgmtd's vty answers (None), else why not."
    if "mgmtd" in node.daemons_not_running():
        return "mgmtd ended when the connection of its vtys ended"
    status, out, err = node.net.cmd_status(
        "vtysh -d mgmtd -c 'show mgmt datastore candidate'", warn=False
    )
    return None if status == 0 and "Locked" in out else "%s %s%s" % (status, out, err)


def free_cells(node):
    "A check for wait(): no session holds a part of a datastore (None)."
    held = {cell: lock_holder(node, *cell) for cell in CELLS}
    held = {cell: h for cell, h in held.items() if h is not None}
    return None if not held else "held: %s" % held


def drop(node, end):
    node.net.cmd_status("vtysh -d mgmtd -c '%s'" % (DROP % end), warn=False)
    wait(lambda: mgmtd_answers(node), "mgmtd's vtys did not come back")
    mgmtd_sound(node)


@pytest.mark.parametrize("end", ["client-end", "server-end"])
def test_load_with_a_staged_line(tgen, end):
    """A file load of a vtysh to mgmtd has staged a SID of staticd, not
    committed. The connection ends: mgmtd runs, the line is gone from the
    candidate, nothing holds a part of a datastore."""
    r1 = tgen.gears["r1"]
    before = routing(r1)
    load = vtysh_session(
        r1,
        ["-d", "mgmtd"],
        [
            "configure terminal file-lock",
            "XFRR_start_configuration",
        ]
        + sid_header()
        + [SID_LINE % STAGED],
    )
    try:
        wait(
            lambda: None if STAGED in routing(r1, "candidate") else "not staged",
            "the load did not stage its line",
        )
        assert lock_holder(r1, "running") is not None, "the load holds nothing"
        drop(r1, end)
        wait(lambda: free_cells(r1), "a part stays held after the sessions ended")
        assert routing(r1, "candidate") == before, (
            "the staged line of the load stays in the candidate after its session ended: %s"
            % routing(r1, "candidate")
        )
        assert routing(r1) == before
    finally:
        end_session(load)
        reset_if_running(r1)


@pytest.mark.parametrize("end", ["client-end", "server-end"])
def test_exclusive_mode_with_a_change(tgen, end):
    """A vtysh in the exclusive mode of the MD-CLI has added T70, not
    committed. The connection ends: mgmtd runs, T70 is in neither
    datastore, nothing holds a part of a datastore."""
    r1 = tgen.gears["r1"]
    exclusive = vtysh_session(
        r1, [], ["/!md-cli", "edit-config exclusive", l3vpn("T70")]
    )
    try:
        wait(
            lambda: None if names(r1, "candidate") == ["T70"] else "no T70",
            "the exclusive session did not add T70",
        )
        drop(r1, end)
        wait(lambda: free_cells(r1), "a part stays held after the sessions ended")
        assert names(r1, "candidate") == [], (
            "the change of the exclusive mode stays in the candidate after its session ended: %s"
            % names(r1, "candidate")
        )
        assert names(r1) == []
    finally:
        end_session(exclusive)
        reset_if_running(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
