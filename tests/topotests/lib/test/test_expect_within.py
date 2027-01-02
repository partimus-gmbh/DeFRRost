# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""Tests for expect_within() and what waits by it, with a clock that only the test moves."""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.topotest import add_kernel_route, expect_within  # noqa: E402


class Clock:
    "Stands in for the time module of lib.topotest."

    def __init__(self):
        self.now = 1000.0
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    fake = Clock()
    monkeypatch.setattr(topotest, "time", fake)
    return fake


def source(clock, since, value="up", before="down", takes=0):
    """A function that answers before, and value from since seconds on. A call
    takes that many seconds and answers what is true at its end."""
    start = clock.now

    def state():
        clock.now += takes
        return value if clock.now - start >= since else before

    return state


def failure(*args, **kwargs):
    with pytest.raises(AssertionError) as caught:
        expect_within(*args, **kwargs)
    return str(caught.value)


def test_there_at_once(clock):
    assert expect_within(source(clock, 0), "up", 5) == "up"
    assert clock.sleeps == []


def test_there_within_a_short_limit(clock):
    assert expect_within(source(clock, 1), "up", 2, wait=0.5) == "up"
    assert clock.sleeps == [0.5, 0.5]


def test_there_at_the_limit(clock):
    assert expect_within(source(clock, 2), "up", 2, wait=0.5) == "up"


@pytest.mark.parametrize("limit", [0.5, 1, 5, 10, 14, 15, 20])
def test_a_limit_is_not_stretched(clock, limit):
    start = clock.now
    text = failure(source(clock, limit + 1), "up", limit)
    assert "not within %s s, wanted 'up', got 'down'" % limit in text
    assert clock.now - start == limit


def test_failure_names_the_wait_and_the_last_value(clock):
    text = failure(iter([1, 2, 3, 4]).__next__, 9, 1.5, desc="the count", wait=0.5)
    assert text == (
        "the count: not within 1.5 s, wanted 9, got 4 after 1.50 s and 4 tries"
    )


def test_the_name_of_a_function(clock):
    state = source(clock, 9)
    assert failure(state, "up", 1).startswith("state: not within 1 s")
    assert failure(functools.partial(state), "up", 1).startswith("state: not within")


def test_a_wait_ends_at_the_limit(clock):
    failure(source(clock, 60), "up", 3, wait=2)
    assert clock.sleeps == [2, 1]


def test_the_time_of_the_calls_counts(clock):
    text = failure(source(clock, 60, takes=4), "up", 10, wait=1)
    assert "after 14.00 s and 3 tries" in text
    assert clock.sleeps == [1, 1]


def test_a_call_that_ends_after_the_limit_is_late(clock):
    text = failure(source(clock, 0, takes=3), "up", 2)
    assert text == "state: late, not within 2 s, got 'up' after 3.00 s and 1 tries"


def test_a_value_from_after_the_limit_is_late(clock):
    text = failure(source(clock, 11, takes=1), "up", 10, wait=3)
    assert "late, not within 10 s, got 'up' after 11.00 s" in text


@pytest.mark.parametrize("value", [None, False, 0, {}, []])
def test_a_wanted_value_that_is_false(clock, value):
    got = expect_within(source(clock, 1, value=value, before="no"), value, 2)
    assert got == value
    assert "got 'no'" in failure(source(clock, 9, value, "no"), value, 2)


if __name__ == "__main__":
    sys.exit(pytest.main())


class Kernel:
    "A gear whose kernel takes a route from ready seconds on."

    def __init__(self, clock, ready):
        self.name, self.net, self.asked = "r1", self, []
        self._word = source(
            clock,
            ready,
            (0, "", ""),
            (2, "", "Error: Nexthop has invalid gateway.\n"),
        )

    def cmd_status(self, cmd, warn):  # pylint: disable=unused-argument
        self.asked.append(cmd)
        return self._word()


def test_a_kernel_route_waits_for_its_address(clock):
    kernel = Kernel(clock, 1)
    add_kernel_route(kernel, "default via 10.0.0.1")
    assert kernel.asked == ["ip -4 route replace default via 10.0.0.1"] * 3


def test_an_ipv6_route_at_once(clock):
    kernel = Kernel(clock, 0)
    add_kernel_route(kernel, "default via 2001:db8::1")
    assert kernel.asked == ["ip -6 route replace default via 2001:db8::1"]


def test_a_kernel_route_that_is_never_taken(clock):
    with pytest.raises(AssertionError) as caught:
        add_kernel_route(Kernel(clock, 60), "default via 10.0.0.1")
    assert "r1: the route default via 10.0.0.1: not within 30 s" in str(caught.value)
    assert "refused: Error: Nexthop has invalid gateway." in str(caught.value)
