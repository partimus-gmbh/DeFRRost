#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
mgmtd ends (SIGTERM) while a vtysh session is in the exclusive mode of the
MD-CLI and native sessions hold the legacy CLI's locks of candidate and
running. The sessions close as mgmtd ends: the exclusive one puts
running's model-driven part back over the candidate and all release their
locks. mgmtd must end cleanly: no report of AddressSanitizer, no signal.
"""

import os
import signal
import subprocess

import pytest
from lib.mgmt_apply_order import wait
from lib.mgmt_edit import FE_CLIENT, lock_holder, mgmtd_asan_reports
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))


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


def vtysh_session(router, lines):
    "A vtysh that reads lines from a pipe that stays open."
    proc = router.net.popen(
        ["vtysh"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    proc.stdin.write("".join(line + "\n" for line in lines))
    proc.stdin.flush()
    return proc


def native_holder(router, datastore):
    "A native session that holds the legacy CLI's lock of datastore until its input ends."
    proc = router.net.popen(
        [FE_CLIENT, "--hold-lock", datastore],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc


def test_end_with_an_exclusive_and_a_legacy_lock_session(tgen):
    r1 = tgen.gears["r1"]
    exclusive = vtysh_session(r1, ["/!md-cli", "edit-config exclusive"])
    holders = [native_holder(r1, ds) for ds in ("candidate", "running")]
    try:

        def locked():
            held = (
                lock_holder(r1, "candidate", "md-cli"),
                lock_holder(r1, "candidate", "legacy-cli"),
                lock_holder(r1, "running", "legacy-cli"),
            )
            return None if None not in held else "locks: %s" % (held,)

        wait(locked, "the sessions did not take their locks")
        mgmtd = [p for name, p in r1.net.listDaemons() if name == "mgmtd"]
        assert len(mgmtd) == 1, "mgmtd: %s" % mgmtd
        assert mgmtd[0].signal(signal.SIGTERM), "mgmtd ended before SIGTERM"
        assert mgmtd[0].wait(30), "mgmtd did not end within 30 s of SIGTERM"
        r1.net.daemonsEndedByTest(["mgmtd"])
        reports = mgmtd_asan_reports(r1)
        assert not reports, "AddressSanitizer on mgmtd:\n%s" % reports[:4000]
    finally:
        for proc in [exclusive] + holders:
            # communicate() ends the input, the session closes with it
            try:
                out, _ = proc.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, _ = proc.communicate()
            logger.info("session %s:\n%s", proc.returncode, out)
