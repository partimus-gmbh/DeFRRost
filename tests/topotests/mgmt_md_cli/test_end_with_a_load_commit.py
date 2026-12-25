#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
mgmtd ends (SIGTERM) while the commit of the text of a file load runs:
staticd keeps it before its validation. The session of the load closes as
mgmtd ends, inside the commit of its part, and the load ends with that
commit. mgmtd must end cleanly: no report of AddressSanitizer, no failed
assertion.
"""

import os
import signal
import subprocess
import sys

import pytest
from lib.fe_session import transactions
from lib.mgmt_apply_order import wait
from lib.mgmt_edit import mgmtd_asan_reports
from lib.topogen import Topogen
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.static_sids import sid, sid_text
from lock_lib import hold_validation, release_validation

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


def test_end_inside_the_commit_of_a_load(tgen):
    r1 = tgen.gears["r1"]
    hold_validation(r1)
    load = r1.net.popen(
        ["vtysh"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        load.stdin.write(
            "configure terminal file-lock\n"
            "XFRR_start_configuration\n"
            + sid_text(sid(61))
            + "XFRR_end_configuration\n"
        )
        load.stdin.flush()

        def committing():
            return None if transactions(r1) else "no commit runs"

        wait(committing, "the commit of the load's text did not start")
        mgmtd = [p for name, p in r1.net.listDaemons() if name == "mgmtd"]
        assert len(mgmtd) == 1, "mgmtd: %s" % mgmtd
        assert mgmtd[0].signal(signal.SIGTERM), "mgmtd ended before SIGTERM"
        assert mgmtd[0].wait(30), "mgmtd did not end within 30 s of SIGTERM"
        r1.net.daemonsEndedByTest(["mgmtd"])
        reports = mgmtd_asan_reports(r1)
        assert not reports, "AddressSanitizer on mgmtd:\n%s" % reports[:4000]
        with open(
            os.path.join(r1.gearlogdir, "mgmtd.log"), encoding="utf-8", errors="replace"
        ) as log:
            failed = [
                line for line in log if ") failed" in line and "assertion (" in line
            ]
        assert not failed, "mgmtd failed an assertion:\n%s" % "".join(failed)
    finally:
        release_validation(r1)
        try:
            out, _ = load.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            load.kill()
            out, _ = load.communicate()
        logger.info("vtysh %s:\n%s", load.returncode, out)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
