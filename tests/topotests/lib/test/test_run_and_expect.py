#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_run_and_expect.py
# Tests for library function: run_and_expect(_type)().
#
# Copyright (c) 2019 by
# Network Device Education Foundation, Inc. ("NetDEF")
#

"""
Tests for the `run_and_expect(_type)()` functions.
"""

import os
import sys
import pytest

# Save the Current Working Directory to find lib files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import topotest
from lib.topotest import run_and_expect_type

# the least the helper takes: count * wait of at least 5 seconds
TIMERS = {"count": 5, "wait": 1}


def test_run_and_expect_type_rejects_short_waits():
    "A wait of less than 5 seconds in all is refused before the first try."
    with pytest.raises(AssertionError, match="Waiting time is too small"):
        run_and_expect_type(lambda: True, bool, count=1, wait=0)


def test_run_and_expect_type(monkeypatch):
    "Test basic `run_and_expect_type` functionality."

    sleeps = []
    monkeypatch.setattr(topotest.time, "sleep", sleeps.append)

    def return_true():
        "Test function that returns `True`."
        return True

    # Test value success.
    success, value = run_and_expect_type(return_true, bool, **TIMERS, avalue=True)
    assert success is True
    assert value is True

    # Test value failure.
    success, value = run_and_expect_type(return_true, bool, **TIMERS, avalue=False)
    assert success is False
    assert value is True

    # Test type success.
    success, value = run_and_expect_type(return_true, bool, **TIMERS)
    assert success is True
    assert value is True

    # Test type failure.
    success, value = run_and_expect_type(return_true, str, **TIMERS)
    assert success is False
    assert value is True

    # Test type failure, return correct type.
    success, value = run_and_expect_type(return_true, str, **TIMERS, avalue=True)
    assert success is False
    assert value is True

    # every failure tried count times, sleeping wait between the tries
    assert sleeps == [1] * 5 * 3, sleeps


if __name__ == "__main__":
    sys.exit(pytest.main())
