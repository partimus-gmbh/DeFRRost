#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The MD-CLI session of a vtysh lives as long as the vtysh's connection to
mgmtd. When that connection ends between two lines, the place and the mode
the prompt showed are gone with the session: the next line fails with a
message, it does not run against the prompt's old place, nor in a new
session at /, and a line that did not reach mgmtd is not reported as done.

- mgmtd ends the connections of its vtys and runs on: a line relative to
  the place /show ip fails, the line after it runs in a new session.
- mgmtd is killed while the global mode is open: the commit fails.
"""

import os

import pytest
from lib.common_config import start_router_daemons
from lib.md_cli import terminal
from lib.mgmt_apply_order import wait
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

# the address of lo in r1/frr.conf
ROUTE = "10.10.10.10/32"
CONNECTED = "directly connected"
ENDED = "The MD-CLI session of this vtysh ended"
# mgmtd ends the connections of its vtys, then waits until they answer again
DROP = (
    "vtysh -d mgmtd -c 'mgmt frontend test drop-connection server-end';"
    " for i in $(seq 30); do"
    " vtysh -d mgmtd -c 'show mgmt datastore candidate' | grep -q Locked && break;"
    " sleep 1; done"
)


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


def mgmtd_answers(node):
    "A check for wait(): mgmtd's vty answers (None), else why not."
    status, out, err = node.net.cmd_status(
        "vtysh -d mgmtd -c 'show mgmt datastore candidate'", warn=False
    )
    return None if status == 0 and "Locked" in out else "%s %s%s" % (status, out, err)


def test_relative_line_after_lost_session(tgen):
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "/show ip"},
            {"shell": DROP},
            {"send": "route " + ROUTE},
            {"send": "/show ip route " + ROUTE},
        ],
    )
    assert "\n[/show ip]\n" in res[1], res[1]
    # read against the place of a session that is gone: not run
    assert ENDED in res[3], res[3]
    assert CONNECTED not in res[3], res[3]
    # the new session runs the next line
    assert ENDED not in res[4] and CONNECTED in res[4], res[4]


def test_unsent_commit_fails(tgen):
    r1 = tgen.gears["r1"]
    try:
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config global"},
                {"signal": ["mgmtd", "SIGKILL"], "shell": "sleep 1"},
                {"send": "commit"},
            ],
        )
    finally:
        start_router_daemons(tgen, "r1", ["mgmtd"])
        wait(lambda: mgmtd_answers(r1), "mgmtd did not come back")
    assert "Global mode" in res[1], res[1]
    # mgmtd is gone, the commit could not be sent: it failed
    assert ENDED in res[3], res[3]
