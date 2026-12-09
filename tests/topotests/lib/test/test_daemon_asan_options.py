#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The AddressSanitizer options a daemon of a topology starts with.

AddressSanitizer keeps up to 256 MB of freed memory per process by
default. bgpd and mgmtd free enough to fill it, so a topology of eleven
routers held about 4 GB of it, and parallel workers ran the runner out
of memory: the kernel killed daemons without a line in their logs.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.topotest import ASAN_QUARANTINE_MB, daemon_asan_options


def options(env):
    assert env.startswith("ASAN_OPTIONS=")
    return dict(o.split("=", 1) for o in env[len("ASAN_OPTIONS=") :].split(":"))


def test_quarantine_is_bounded():
    opts = options(daemon_asan_options("/tmp/t", "r1", "bgpd", False))
    assert int(opts["quarantine_size_mb"]) == ASAN_QUARANTINE_MB
    assert 0 < ASAN_QUARANTINE_MB < 256


def test_log_path_per_router_and_daemon():
    opts = options(daemon_asan_options("/tmp/t", "r1", "bgpd", False))
    assert opts["log_path"] == "/tmp/t/r1.asan.bgpd"


def test_abort_only_when_asked():
    assert "abort_on_error" not in options(
        daemon_asan_options("/tmp/t", "r1", "bgpd", False)
    )
    opts = options(daemon_asan_options("/tmp/t", "r1", "bgpd", True))
    assert opts["abort_on_error"] == "1"
