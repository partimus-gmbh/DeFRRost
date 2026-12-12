#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Running is whole only once a complete configuration was applied: the
loader of the complete file (`vtysh -b`) says so to mgmtd at the end of
its load, after all of the file applied, and frr-reload.py says so after
all of its batches applied. A session that ends without that word, a
file vtysh failed on and a load of a part never make running whole: a
backend that outlived mgmtd with configuration keeps it, not in sync.

r1 runs mgmtd, zebra and staticd. Each test starts from staticd in sync
with HELD, mgmtd restarted alone after that, no load yet.

- A session that locks the datastores for a load and closes before any
  command.
- A session that commits the text of a load and closes before the YANG
  section.
- A file with an unknown command after a valid route: vtysh fails it.
- A load of a part (`vtysh -f`) after a refused startup load.
- frr-reload.py of a file after a refused startup load brings staticd
  into sync with the file.
- A complete load after the bound.
"""

import os
import sys
import time

import pytest
from lib import topotest
from lib import vty_recorder
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    BOUND,
    FRR_CONF,
    LOADED,
    TIMED_OUT,
    in_sync_ok,
    not_in_sync_ok,
    restart_mgmtd,
    startup_config,
    wait_connected,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

RELOAD = "/usr/lib/frr/frr-reload.py"
P_HELD = "10.1.8.0/24"
P_NEW = "10.1.7.0/24"
P_FRAG = "10.1.6.0/24"
P_FINAL = "10.1.5.0/24"
P_LATE = "10.1.4.0/24"
STATICD = ["staticd"]
OK = vty_recorder.CMD_SUCCESS


def statics(*prefixes):
    return "".join("ip route %s Null0\n" % prefix for prefix in prefixes)


HELD = statics(P_HELD)
UNKNOWN = statics(P_NEW) + "no-such-command at all\n"
REFUSED = (
    statics(P_NEW)
    + """!
yang-config json
{
  "frr-defaults:defaults": {
    "profile": "frr-defaults:no-such-profile"
  }
}
"""
)


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    # the tests load frr.conf themselves
    r1.net.skip_unified_vtysh = True
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def has_route(router, prefix):
    out = router.vtysh_cmd("show ip route %s json" % prefix, isjson=True)
    return prefix in out


def routes_ok(router, present=(), absent=()):
    "zebra has the routes to present and none to absent, within 30 s."

    def check():
        wrong = [p for p in present if not has_route(router, p)]
        wrong += ["no " + p for p in absent if has_route(router, p)]
        return None if not wrong else "routes wrong: %s" % wrong

    ok, why = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert ok, why


def load(router, text, command):
    "Write text into frr.conf and run command. Returns (status, output)."
    write_daemon_file(router, FRR_CONF, text)
    status, out, err = router.net.cmd_status(command, warn=False)
    return status, out + err


def load_ok(router, text, command="vtysh -b -d mgmtd"):
    status, out = load(router, text, command)
    assert status == 0, "%s exited %d:\n%s" % (command, status, out)


def gate_loaded(router):
    ok, why = topotest.run_and_expect(
        lambda: startup_config(router), LOADED, count=40, wait=0.5
    )
    assert ok, why


def held_by_staticd(router):
    """staticd in sync with HELD, then mgmtd restarted alone: staticd holds
    HELD, mgmtd waits for a load."""
    restart_mgmtd(router)
    wait_connected(router, STATICD)
    load_ok(router, HELD)
    in_sync_ok(router, STATICD)
    routes_ok(router, present=[P_HELD])
    restart_mgmtd(router)
    wait_connected(router, STATICD)


def kept_ok(router, absent=()):
    "staticd keeps HELD, not in sync, and has nothing of absent."
    not_in_sync_ok(router, STATICD)
    routes_ok(router, present=[P_HELD], absent=absent)


def test_first_load(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    load_ok(r1, HELD, "vtysh -b")
    in_sync_ok(r1, STATICD)
    routes_ok(r1, present=[P_HELD])


def test_session_closed_before_any_command(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    steps = [
        ["a", "mgmtd", "enable", OK],
        ["a", "mgmtd", "configure terminal file-lock", OK],
        ["a", "mgmtd", None],
    ]
    replies = vty_recorder.run_steps(r1, steps)
    assert len(replies) == 3, "the session stopped at its setup: %s" % replies
    gate_loaded(r1)
    kept_ok(r1)


def test_session_lost_after_the_text(tgen):
    "The text of the load is committed, the session ends before its section."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    steps = [
        ["a", "mgmtd", "enable", OK],
        ["a", "mgmtd", "configure terminal file-lock", OK],
        ["a", "mgmtd", "XFRR_start_configuration", OK],
        ["a", "mgmtd", "ip route %s Null0" % P_NEW, OK],
        ["a", "mgmtd", "XFRR_end_configuration", OK],
        ["a", "mgmtd", None],
    ]
    replies = vty_recorder.run_steps(r1, steps)
    assert len(replies) == 6, "the session stopped early: %s" % replies
    gate_loaded(r1)
    kept_ok(r1, absent=[P_NEW])


def test_unknown_command_after_a_route(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    status, out = load(r1, UNKNOWN, "vtysh -b -d mgmtd")
    assert status != 0, "vtysh -b accepted the file:\n%s" % out
    gate_loaded(r1)
    kept_ok(r1, absent=[P_NEW])


def test_part_after_a_refused_load(tgen):
    """A load of a part after a refused startup load: staticd keeps what it
    holds and stays not in sync."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    status, out = load(r1, REFUSED, "vtysh -b -d mgmtd")
    assert status != 0, "vtysh -b accepted the file:\n%s" % out
    gate_loaded(r1)
    kept_ok(r1, absent=[P_NEW])

    part = "/tmp/part-%d.conf" % os.getpid()
    write_daemon_file(r1, part, statics(P_FRAG))
    status, out, err = r1.net.cmd_status("vtysh -f " + part, warn=False)
    assert status == 0, "vtysh -f exited %d:\n%s%s" % (status, out, err)
    kept_ok(r1, absent=[P_NEW, P_FRAG])


def test_reload_brings_into_sync(tgen):
    """After a refused startup load, frr-reload.py of a file, all of it
    applied, makes running the file: staticd gets it and drops what it
    held."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    status, out = load(r1, REFUSED, "vtysh -b -d mgmtd")
    assert status != 0, "vtysh -b accepted the file:\n%s" % out
    kept_ok(r1, absent=[P_NEW])
    write_daemon_file(r1, FRR_CONF, statics(P_FINAL))
    status, out, err = r1.net.cmd_status(
        "%s --reload %s" % (RELOAD, FRR_CONF), warn=False
    )
    assert status == 0, "frr-reload exited %d:\n%s%s" % (status, out, err)
    in_sync_ok(r1, STATICD)
    routes_ok(r1, present=[P_FINAL], absent=[P_HELD, P_NEW])


def test_complete_load_after_the_bound(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    started = time.monotonic()
    ok, why = topotest.run_and_expect(
        lambda: startup_config(r1), TIMED_OUT, count=2 * (BOUND + 30), wait=0.5
    )
    assert ok, why
    assert time.monotonic() - started < BOUND + 30
    kept_ok(r1)
    load_ok(r1, statics(P_LATE))
    in_sync_ok(r1, STATICD)
    routes_ok(r1, present=[P_LATE], absent=[P_HELD])
