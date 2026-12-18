#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Running is whole only once a complete configuration was applied: the
loader of the complete file (`vtysh -b`) says so to mgmtd in the locked
session of its load, after all of the file applied, and ends the session
right after. A session that ends without that word, a file vtysh failed
on, a read that stopped early, a load of a part and the word as a line of
a file never make running whole: a backend that outlived mgmtd with
configuration keeps it, not in sync. frr-reload.py refuses to run while a
backend is not in sync and tells to run `vtysh -b`.

r1 runs mgmtd, zebra and staticd. Each test starts from staticd in sync
with HELD, mgmtd restarted alone after that, no load yet.

- A session that locks the datastores for a load and closes before any
  command.
- A session that commits the text of a load and closes before the YANG
  section.
- A file with an unknown command after a valid SID: vtysh fails it.
- A load of a part (`vtysh -f`) after a refused startup load.
- The word as a line of a file, of `vtysh -f` and of `vtysh -b`.
- The word in a load's session, followed by the end of the session (the
  load is complete), by another command, by the word again, or by the
  loss of the session (it is not).
- `exit` or `quit` at the top level with lines behind it, `exit` with
  nothing behind it and `end` with lines behind it.
- frr-reload.py after a refused startup load: refused, staticd stays not
  in sync, until `vtysh -b` of the file.
- A complete load after the bound.
- A loader lost while mgmtd commits its text: its session ends and gives
  its locks back, a load after it goes through.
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
from lib.static_sids import SID_LINE, has_sid, sid, sid_header, sids_text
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
OK = vty_recorder.CMD_SUCCESS
FAILED = vty_recorder.CMD_WARNING_CONFIG_FAILED
LOST = vty_recorder.LOST
DECLARE = "XFRR_load_complete"


def statics(*prefixes):
    return sids_text(prefixes)


def sid_steps(prefix):
    "Steps of a session to mgmtd that add the static SID prefix."
    return [["a", "mgmtd", line, OK] for line in sid_header() + [SID_LINE % prefix]]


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
        *sid_steps(P_NEW),
        ["a", "mgmtd", "XFRR_end_configuration", OK],
        ["a", "mgmtd", None],
    ]
    replies = vty_recorder.run_steps(r1, steps)
    assert len(replies) == len(steps), "the session stopped early: %s" % replies
    gate_loaded(r1)
    kept_ok(r1, absent=[P_NEW])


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

    # the refused load committed its text: a complete load adds to it
    load_ok(r1, statics(P_FINAL))
    in_sync_ok(r1, STATICD)
    sids_ok(r1, present=[P_FINAL, P_NEW], absent=[P_HELD])
    status, out = load(r1, statics(P_LATE), reload)
    assert status == 0, "frr-reload exited %d:\n%s" % (status, out)
    sids_ok(r1, present=[P_LATE], absent=[P_FINAL, P_NEW])


def test_declaration_in_a_file(tgen):
    """The word is no line of a file: vtysh -f of a file with only the word,
    and vtysh -b of a file with a SID and the word, fail and leave staticd
    not in sync."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    part = "/tmp/declaration-%d.conf" % os.getpid()
    write_daemon_file(r1, part, DECLARE + "\n")
    status, out, err = r1.net.cmd_status("vtysh -f " + part, warn=False)
    assert status != 0, "vtysh -f took the word:\n%s%s" % (out, err)
    status, out = load(r1, statics(P_NEW) + DECLARE + "\n", "vtysh -b")
    assert status != 0, "vtysh -b took the word:\n%s" % out
    gate_loaded(r1)
    kept_ok(r1, absent=[P_NEW])


def declared_steps(*after):
    "A load's session that commits P_NEW and declares it complete, then after."
    return [
        ["a", "mgmtd", "enable", OK],
        ["a", "mgmtd", "configure terminal file-lock", OK],
        ["a", "mgmtd", "XFRR_start_configuration", OK],
        *sid_steps(P_NEW),
        ["a", "mgmtd", "XFRR_end_configuration", OK],
        ["a", "mgmtd", DECLARE, OK],
    ] + list(after)


def run_declared(router, *after):
    steps = declared_steps(*after)
    replies = vty_recorder.run_steps(router, steps)
    assert len(replies) == len(steps), "the session stopped early: %s" % replies
    return replies


def test_declaration_then_end(tgen):
    "The word and then the end of the session: running is whole."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    run_declared(r1, ["a", "mgmtd", "end", OK], ["a", "mgmtd", None])
    gate_loaded(r1)
    in_sync_ok(r1, STATICD)
    sids_ok(r1, present=[P_NEW], absent=[P_HELD])


def test_declaration_then_a_command(tgen):
    "Another command after the word withdraws it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    run_declared(
        r1,
        ["a", "mgmtd", SID_LINE % P_FRAG],
        ["a", "mgmtd", "end", OK],
        ["a", "mgmtd", None],
    )
    gate_loaded(r1)
    kept_ok(r1, absent=[P_NEW, P_FRAG])


def test_declaration_twice(tgen):
    "The word is taken once per session: the second one fails and withdraws it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    run_declared(
        r1,
        ["a", "mgmtd", DECLARE, FAILED],
        ["a", "mgmtd", "end", OK],
        ["a", "mgmtd", None],
    )
    gate_loaded(r1)
    kept_ok(r1, absent=[P_NEW])


def test_declaration_then_session_lost(tgen):
    "The session ends after the word without leaving the configuration mode."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    run_declared(r1, ["a", "mgmtd", None])
    gate_loaded(r1)
    kept_ok(r1, absent=[P_NEW])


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


def test_loader_lost_while_its_commit_runs(tgen):
    """The loader sends the end of its text and is lost before mgmtd
    answers: mgmtd ends the session when the answer cannot go out, its
    locks with it. A load after it goes through and is complete."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_by_staticd(r1)
    lines = sid_header() + [SID_LINE % ("fcbb:bbbb:2:%d::/64" % i) for i in range(50)]
    steps = [
        ["a", "mgmtd", "enable", OK],
        ["a", "mgmtd", "configure terminal file-lock", OK],
        ["a", "mgmtd", "XFRR_start_configuration", OK],
    ]
    steps += [["a", "mgmtd", line, OK] for line in lines]
    steps.append(["a", "mgmtd", "XFRR_end_configuration", LOST])
    replies = vty_recorder.run_steps(r1, steps)
    assert len(replies) == len(steps), "the session stopped early: %s" % replies

    load_ok(r1, statics(P_FINAL), "timeout 60 vtysh -b")
    in_sync_ok(r1, STATICD)
    sids_ok(r1, present=[P_FINAL], absent=[P_HELD])
