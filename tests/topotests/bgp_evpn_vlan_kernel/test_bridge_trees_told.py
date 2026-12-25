#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Each link message about a bridge says whether the bridge has multiple
spanning trees, also when it was sent for another change. No daemon runs.
"""

import json
import os
import subprocess
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topolog import logger


def test_every_message_says_it():
    ns = "bropt%d" % os.getpid()
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        p = subprocess.run(
            ["ip", "netns", "exec", ns, sys.executable, "-I"]
            + [os.path.join(CWD, "bropt.py")],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)
    assert p.returncode == 0, p.stderr[-600:]
    steps = json.loads(p.stdout)
    logger.info("bridge messages: %s", p.stdout)
    assert sum(count for _, count, _, _ in steps) > 5, steps
    silent = [step for step in steps if step[1] != step[2]]
    assert not silent, silent
    on = {step: value for step, _, _, value in steps}
    assert on["ip link set br0 mtu 1400"] is False
    assert on["ip link set br0 down"] is True
