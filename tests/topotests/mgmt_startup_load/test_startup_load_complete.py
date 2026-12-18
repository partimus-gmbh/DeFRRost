#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Running is whole only once a load request committed a replace: `vtysh -b`
of the complete file. A file vtysh failed on, a read that stopped early
and a load of a part never make running whole: a backend that outlived
mgmtd with configuration keeps it, not in sync. frr-reload.py refuses to
run while a backend is not in sync and tells to run `vtysh -b`.

r1 runs mgmtd, zebra and staticd. Each test starts from staticd in sync
with HELD, mgmtd restarted alone after that, no load yet.

- A file with an unknown command after a valid SID: vtysh fails it.
- A load of a part (`vtysh -f`) after a refused startup load.
- `exit` or `quit` at the top level with lines behind it, `exit` with
  nothing behind it and `end` with lines behind it.
- frr-reload.py after a refused startup load: refused, staticd stays not
  in sync, until `vtysh -b` of the file.
- A complete load after the bound.
"""

import os
import sys
import time

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.static_sids import has_sid, sid, sids_text
from startup_lib import (
    BOUND,
    FRR_CONF,
    LOADED,
    NOT_WHOLE,
    TIMED_OUT,
    in_sync_ok,
    not_in_sync_ok,
    restart_mgmtd,
    running_config,
    startup_config,
    wait_connected,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

RELOAD = "/usr/lib/frr/frr-reload.py"
P_HELD = sid(8)
P_NEW = sid(7)
P_FRAG = sid(6)
P_FINAL = sid(5)
P_LATE = sid(4)
STATICD = ["staticd"]


def statics(*prefixes):
    return sids_text(prefixes)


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


def sids_ok(router, present=(), absent=()):
    "staticd runs the SIDs present and none of absent, within 30 s."

    def check():
        wrong = [p for p in present if not has_sid(router, p)]
        wrong += ["no " + p for p in absent if has_sid(router, p)]
        return None if not wrong else "SIDs wrong: %s" % wrong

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
    sids_ok(router, present=[P_HELD])
    restart_mgmtd(router)
    wait_connected(router, STATICD)


def kept_ok(router, absent=()):
    "staticd keeps HELD, not in sync, and has nothing of absent."
    not_in_sync_ok(router, STATICD)
    sids_ok(router, present=[P_HELD], absent=absent)


def refused_boot_ok(router, status, out, named):
    """A boot load whose share of mgmtd vtysh refused to submit: vtysh fails
    and names the line, the request still ends at mgmtd, so the gate
    completes at once, not whole, and running has nothing of the file."""
    assert status != 0, "vtysh -b accepted the file:\n%s" % out
    assert named in out, "vtysh -b did not name the line:\n%s" % out
    gate_loaded(router)
    running = running_config(router)
    assert running and running.startswith(NOT_WHOLE), running
    contents = router.vtysh_cmd("show mgmt datastore-contents running json")
    assert P_NEW not in contents, contents


def test_first_load(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    load_ok(r1, HELD, "vtysh -b")
    in_sync_ok(r1, STATICD)
    sids_ok(r1, present=[P_HELD])


def test_unknown_command_after_a_sid(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    status, out = load(r1, UNKNOWN, "vtysh -b -d mgmtd")
    refused_boot_ok(r1, status, out, "no-such-command at all")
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


def test_reload_refused_while_not_in_sync(tgen):
    """After a refused startup load frr-reload.py refuses to run: it names
    staticd and tells to run `vtysh -b`. staticd keeps HELD, not in sync.
    `vtysh -b` of the file brings it into sync, a reload runs after it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    status, out = load(r1, REFUSED, "vtysh -b -d mgmtd")
    assert status != 0, "vtysh -b accepted the file:\n%s" % out
    kept_ok(r1, absent=[P_NEW])

    reload = "%s --reload %s" % (RELOAD, FRR_CONF)
    status, out = load(r1, statics(P_FINAL), reload)
    assert status != 0, "frr-reload ran with staticd not in sync:\n%s" % out
    for word in ("not in sync", "staticd", "vtysh -b"):
        assert word in out, "frr-reload's refusal lacks %r:\n%s" % (word, out)
    kept_ok(r1, absent=[P_NEW, P_FINAL])

    # the refused load committed nothing: the complete load is the file's
    load_ok(r1, statics(P_FINAL))
    in_sync_ok(r1, STATICD)
    sids_ok(r1, present=[P_FINAL], absent=[P_HELD, P_NEW])
    status, out = load(r1, statics(P_LATE), reload)
    assert status == 0, "frr-reload exited %d:\n%s" % (status, out)
    sids_ok(r1, present=[P_LATE], absent=[P_FINAL, P_NEW])


@pytest.mark.parametrize("word", ["exit", "quit"])
def test_early_exit(tgen, word):
    "word at the top level with a SID behind it: the read is not complete."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    status, out = load(r1, statics(P_NEW) + word + "\n" + statics(P_FRAG), "vtysh -b")
    refused_boot_ok(r1, status, out, "%s ends the read" % word)
    kept_ok(r1, absent=[P_NEW, P_FRAG])


def test_exit_at_the_end(tgen):
    "exit with nothing but a comment behind it: the read is complete."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    load_ok(r1, statics(P_NEW) + "exit\n!\n", "vtysh -b")
    in_sync_ok(r1, STATICD)
    sids_ok(r1, present=[P_NEW], absent=[P_HELD])


def test_end_inside(tgen):
    "end with a SID behind it: vtysh reads on, the read is complete."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    load_ok(r1, statics(P_NEW) + "end\n" + statics(P_FRAG), "vtysh -b")
    in_sync_ok(r1, STATICD)
    sids_ok(r1, present=[P_NEW, P_FRAG], absent=[P_HELD])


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
    sids_ok(r1, present=[P_LATE], absent=[P_HELD])
