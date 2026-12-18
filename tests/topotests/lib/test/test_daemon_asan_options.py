#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The AddressSanitizer options a daemon of a topology starts with.

The freed memory AddressSanitizer keeps per process is left at its own
default unless the run gives a bound (--asan-quarantine-mb).
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.topotest import daemon_asan_options


def options(env):
    assert env.startswith("ASAN_OPTIONS=")
    return dict(o.split("=", 1) for o in env[len("ASAN_OPTIONS=") :].split(":"))


def test_quarantine_left_to_the_sanitizer_by_default():
    opts = options(daemon_asan_options("/tmp/t", "r1", "bgpd", False))
    assert "quarantine_size_mb" not in opts


def test_quarantine_bounded_when_asked():
    opts = options(daemon_asan_options("/tmp/t", "r1", "bgpd", False, 32))
    assert opts["quarantine_size_mb"] == "32"


def test_quarantine_can_be_turned_off():
    opts = options(daemon_asan_options("/tmp/t", "r1", "bgpd", True, 0))
    assert opts["quarantine_size_mb"] == "0"
    assert opts["abort_on_error"] == "1"


def test_log_path_per_router_and_daemon():
    opts = options(daemon_asan_options("/tmp/t", "r1", "bgpd", False))
    assert opts["log_path"] == "/tmp/t/r1.asan.bgpd"


def test_abort_only_when_asked():
    assert "abort_on_error" not in options(
        daemon_asan_options("/tmp/t", "r1", "bgpd", False)
    )
    opts = options(daemon_asan_options("/tmp/t", "r1", "bgpd", True))
    assert opts["abort_on_error"] == "1"
