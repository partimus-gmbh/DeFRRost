#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
mgmtd ends while the commit of a load is applied.

Every backend validated the load's target, so running takes it: zebra
keeps its apply when mgmtd gets SIGTERM. The load is not refused: its apply
ends at once, the sender is answered committed with problems naming zebra,
which had not applied the changes, and mgmtd ends cleanly. The helpers and
the router are those of test_mgmt_load_request.py, in a module of its own
because mgmtd does not come back.
"""

import json
import re
import signal
import subprocess
import sys

import pytest
from lib.mgmt_apply_order import HOLD, RELEASE, held, hook, wait
from lib.mgmt_edit import mgmtd_asan_reports
from lib.topolog import logger

from test_mgmt_load_request import (  # pylint: disable=unused-import
    client_cmd,
    frames,
    mgmtd_log,
    payload,
    replace_text,
    skip_on_failure,
    submit_answer,
    tgen,
)

pytestmark = [pytest.mark.mgmtd]


def test_mgmtd_ends_while_a_load_applies(tgen):
    """mgmtd ends (SIGTERM) after the load's commit is PREPARED, zebra's
    apply outstanding: the answer is committed with problems, zebra named."""
    r1 = tgen.gears["r1"]
    hook(r1, "zebra", HOLD)
    client = r1.net.popen(
        client_cmd(r1, frames(payload(replace_text("applied")))),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait(lambda: held(r1, "zebra"), "the load's apply did not reach zebra")
        mgmtd = [p for name, p in r1.net.listDaemons() if name == "mgmtd"]
        assert len(mgmtd) == 1, "mgmtd: %s" % mgmtd
        assert mgmtd[0].signal(signal.SIGTERM), "mgmtd ended before SIGTERM"
        assert mgmtd[0].wait(30), "mgmtd did not end within 30 s of SIGTERM"
        r1.net.daemonsEndedByTest(["mgmtd"])
    finally:
        r1.net.cmd_status("vtysh -d zebra -c '%s'" % RELEASE, warn=False)
        try:
            out, _ = client.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            client.kill()
            out, _ = client.communicate()
    logger.info("load client: %s", out)
    code, answer, text = submit_answer(json.loads(out))
    match = re.match(r"load-answer committed-with-problems names=(\S+)$", answer)
    assert match, text
    assert "zebra" in match.group(1).split(","), text
    assert code == 1, text
    assert "had not applied the changes when mgmtd ended" in text, text
    reports = mgmtd_asan_reports(r1)
    assert not reports, "AddressSanitizer on mgmtd:\n%s" % reports[:4000]
    failed = [
        l for l in mgmtd_log(r1).splitlines() if ") failed" in l and "assertion (" in l
    ]
    assert not failed, "mgmtd failed an assertion:\n%s" % "\n".join(failed)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
