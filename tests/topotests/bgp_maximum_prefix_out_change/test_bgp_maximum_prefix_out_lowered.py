#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The limit lowered to the number of routes the neighbor has.

The topology is in outbound_lib.py. r2 has two routes of each family and may
have three. When r1's limit becomes two, r2 keeps both.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
import outbound_lib
from lib import topotest
from lib.topogen import get_topogen

pytestmark = [pytest.mark.bgpd]


def setup_module(mod):
    outbound_lib.start(mod.__name__)


def teardown_module(_mod):
    outbound_lib.stop()


def test_limit_lowered():
    "r2 keeps the routes it has."
    tgen = outbound_lib.skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    outbound_lib.set_limit(r1, 3)
    outbound_lib.announce_all(0, 1)
    outbound_lib.announce_all(1, 1)
    outbound_lib.expect_state(r2, 1, 1)
    outbound_lib.set_limit(r1, 2)

    # the change of the limit is done some time after its commit: r2 loses
    # nothing in the time that it takes and after it
    want = outbound_lib.wanted(1, 1)
    lost, _ = topotest.run_and_expect(
        lambda: outbound_lib.state(r2) != want, True, count=20, wait=1
    )
    assert not lost, "r2 has %s" % outbound_lib.state(r2)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
