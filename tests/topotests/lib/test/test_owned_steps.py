# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
owned_steps() without a router: what it takes back, and what it leaves, when
a step fails, when the test inside fails and when taking a step back fails.
"""

import pytest

from lib.owned_steps import owned_steps

STEPS = [
    ("add br", "del br"),
    ("add vx", "del vx"),
    ("set vx up", None),
]


class Router:
    "The devices of a router and the commands it was given, in their order."

    def __init__(self, devices=(), stuck=()):
        self.devices = set(devices)
        self.stuck = set(stuck)
        self.given = []

    def cmd_raises(self, line):
        self.given.append(line)
        verb, name = line.split()[:2]
        if verb == "add":
            if name in self.devices:
                raise RuntimeError("%s exists" % name)
            self.devices.add(name)
        elif verb == "del":
            if name in self.stuck or name not in self.devices:
                raise RuntimeError("cannot delete %s" % name)
            self.devices.remove(name)
        return ""


def test_all_steps_are_taken_back_in_reverse():
    router = Router()
    with owned_steps(router, STEPS):
        assert router.devices == {"br", "vx"}
    assert router.devices == set()
    assert router.given == ["add br", "add vx", "set vx up", "del vx", "del br"]


def test_a_device_that_was_there_is_not_removed():
    router = Router(devices=["br"])
    with pytest.raises(RuntimeError, match="br exists"):
        with owned_steps(router, STEPS):
            pytest.fail("the block ran although the first step failed")
    assert router.devices == {"br"}
    assert router.given == ["add br"]


def test_a_later_step_fails_and_only_the_own_device_goes():
    router = Router(devices=["vx"])
    with pytest.raises(RuntimeError, match="vx exists"):
        with owned_steps(router, STEPS):
            pytest.fail("the block ran although the second step failed")
    assert router.devices == {"vx"}
    assert router.given == ["add br", "add vx", "del br"]


def test_a_failure_inside_takes_every_step_back():
    router = Router()
    with pytest.raises(ZeroDivisionError):
        with owned_steps(router, STEPS):
            _ = 1 / 0
    assert router.devices == set()


def test_a_removal_that_fails_is_an_error_and_the_others_run():
    router = Router(stuck=["vx"])
    with pytest.raises(RuntimeError, match="cannot delete vx"):
        with owned_steps(router, STEPS):
            pass
    assert router.devices == {"vx"}
    assert router.given[-2:] == ["del vx", "del br"]
