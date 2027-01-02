#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route that changes while its neighbor has as many as it may get.

The topology is in outbound_lib.py. A route r2 has already is no further
one: when it changes, r2 gets the change and its traffic to the prefix goes
on, below the limit and at it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
import outbound_lib
from lib.topogen import get_topogen

pytestmark = [pytest.mark.bgpd]


def setup_module(mod):
    outbound_lib.start(mod.__name__)


def teardown_module(_mod):
    outbound_lib.stop()


def test_change_below_the_limit():
    "One route of two that r2 may have: it gets the change."
    r2 = outbound_lib.skip_on_failure().gears["r2"]

    outbound_lib.announce_all(0, 1)
    outbound_lib.expect_state(r2, 1)
    outbound_lib.announce_all(0, 2)
    outbound_lib.expect_state(r2, 2)


def test_change_at_the_limit():
    "Two routes of two that r2 may have: it gets the change of one."
    r2 = outbound_lib.skip_on_failure().gears["r2"]

    outbound_lib.announce_all(1, 1)
    outbound_lib.expect_state(r2, 2, 1)
    outbound_lib.announce_all(0, 3)
    outbound_lib.expect_state(r2, 3, 1)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
