#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The check behind same_tree() (scalars_lib.py) certifies only the sessions
the topology gives. No router runs here: stand-ins answer the neighbor
reply each case gives, and settled() is read more often than SETTLE.

- The topology's sessions: from the frr.conf of each classic router the
  module starts (its names, never the routers that run); a router without
  one fails.
- An unreadable reply of a router never settles, nor does a router that is
  missing from what is read, nor an empty set of expected sessions (an
  unreadable reply and an otherwise stable observation must not pass
  with no session at all).
- The expected sessions, Established and stable: settled.
- A live answer of None is compared after a restart like any other.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from scalars_lib import SETTLE, expected_sessions, settled

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


class StandInRouter:
    "A router whose neighbor reply is the text given."

    def __init__(self, reply):
        self.reply = reply

    def vtysh_cmd(self, command):
        assert command == "show bgp neighbors json", command
        return self.reply


class StandInTopogen:
    "The routers of a topology, by name."

    def __init__(self, routers):
        self.gears = routers

    def routers(self):
        return self.gears


def established(*addresses):
    "The neighbor reply of a router with each of addresses Established once."
    return json.dumps(
        {
            address: {"bgpState": "Established", "connectionsEstablished": 1}
            for address in addresses
        }
    )


def reads(check):
    "The answers of check over more reads than settling needs."
    return [check() for _ in range(SETTLE + 2)]


def test_the_topology_gives_the_sessions():
    assert expected_sessions(("r1", "r2", "r3"), "scalars") == {
        "r2 192.0.2.1",
        "r2 2001:db8:1::1",
        "r3 192.0.2.1",
    }


def test_a_router_without_configuration_fails():
    with pytest.raises(AssertionError):
        expected_sessions(("r1", "r9"), "scalars")


def test_a_router_that_does_not_run_is_expected():
    """r2 is one of the module's routers but not among those that run: the
    sessions expected still hold r2's, and the one of r3 alone, Established
    and stable, never settles."""
    expected = expected_sessions(("r1", "r2", "r3"), "scalars")
    assert "r2 192.0.2.1" in expected, expected
    tgen = StandInTopogen(
        {"r1": StandInRouter(""), "r3": StandInRouter(established("192.0.2.1"))}
    )
    check, run = settled(tgen, lambda: {"stable": True}, expected)
    answers = reads(check)
    assert None not in answers, answers
    assert run["sessions"] is None, run


def test_an_unreadable_router_never_settles():
    tgen = StandInTopogen({"r1": StandInRouter(""), "r3": StandInRouter("% no JSON")})
    check, run = settled(tgen, lambda: {"stable": True}, {"r3 192.0.2.1"})
    answers = reads(check)
    assert None not in answers, answers
    assert run["sessions"] is None, run


def test_a_missing_router_never_settles():
    tgen = StandInTopogen(
        {"r1": StandInRouter(""), "r3": StandInRouter(established("192.0.2.1"))}
    )
    check, _ = settled(tgen, lambda: {"stable": True}, {"r2 192.0.2.1", "r3 192.0.2.1"})
    answers = reads(check)
    assert None not in answers, answers


def test_no_session_expected_fails():
    tgen = StandInTopogen({"r1": StandInRouter("")})
    with pytest.raises(AssertionError):
        settled(tgen, lambda: {"stable": True}, set())


def test_a_live_answer_of_none_is_compared():
    """A live answer of None (an observation of no path) is the answer the
    later reads must give: before, None meant "no answer given" and any
    settled answer after a restart passed."""
    tgen = StandInTopogen(
        {"r1": StandInRouter(""), "r3": StandInRouter(established("192.0.2.1"))}
    )
    check, _ = settled(tgen, lambda: "a path", {"r3 192.0.2.1"}, want=None)
    answers = reads(check)
    assert None not in answers, answers
    check, _ = settled(tgen, lambda: None, {"r3 192.0.2.1"}, want=None)
    answers = reads(check)
    assert answers[SETTLE - 1] is None, answers


def test_the_expected_sessions_settle():
    tgen = StandInTopogen(
        {"r1": StandInRouter(""), "r3": StandInRouter(established("192.0.2.1"))}
    )
    check, run = settled(tgen, lambda: {"stable": True}, {"r3 192.0.2.1"})
    answers = reads(check)
    assert answers[SETTLE - 1] is None, answers
    assert run["sessions"] == {"r3 192.0.2.1": ("Established", 1)}, run
