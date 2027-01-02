#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The check behind the restart helpers (lib/bgp_restart_peers.py, used by
restart_bgpd() of neighbor_lib.py and tenant_lib.py, cold_start() of
tenant_lib.py and lu_owner_lib.py). No router runs here: stand-ins answer
the neighbor reply each case gives.

- A peer that still shows the session of before the restart (the read
  that equalled the live one by accident) does not pass.
- A peer whose session is down, that has no such neighbor or answers no
  JSON does not pass.
- A peer without a note of before does not pass, and no peer at all is
  refused: a helper told of no session passed on what the peers kept.
- A session that was not up before the restart is refused when it is
  noted.
- Every peer on a new connection, Established: passes.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.bgp_restart_peers import sessions_back, sessions_before

pytestmark = [pytest.mark.bgpd]

R1 = "192.0.2.1"


class StandInRouter:
    "A router whose neighbor reply is the text given, changed by set()."

    def __init__(self, name, reply):
        self.name = name
        self.reply = reply

    def set(self, reply):
        self.reply = reply

    def vtysh_cmd(self, command):
        assert command == "show bgp neighbors %s json" % R1, command
        return self.reply


def neighbor(state, connections):
    "The reply of a router whose neighbor R1 is in state after connections sessions."
    return json.dumps({R1: {"bgpState": state, "connectionsEstablished": connections}})


def noted(*routers):
    "sessions_before() of the routers' R1 sessions, read at once."
    return sessions_before([(router, R1) for router in routers], count=1)


def test_the_session_of_before_does_not_pass():
    r2 = StandInRouter("r2", neighbor("Established", 1))
    before = noted(r2)
    assert sessions_back([(r2, R1)], before)() is not None


def test_a_session_down_does_not_pass():
    r2 = StandInRouter("r2", neighbor("Established", 1))
    before = noted(r2)
    for reply in (neighbor("Active", 1), neighbor("Idle", 2), "{}", "% no JSON"):
        r2.set(reply)
        assert sessions_back([(r2, R1)], before)() is not None, reply


def test_one_peer_of_two_still_old_does_not_pass():
    r2 = StandInRouter("r2", neighbor("Established", 1))
    r3 = StandInRouter("r3", neighbor("Established", 4))
    before = noted(r2, r3)
    r2.set(neighbor("Established", 2))
    assert sessions_back([(r2, R1), (r3, R1)], before)() is not None


def test_a_peer_without_a_note_does_not_pass():
    r2 = StandInRouter("r2", neighbor("Established", 1))
    r3 = StandInRouter("r3", neighbor("Established", 1))
    before = noted(r2)
    r2.set(neighbor("Established", 2))
    r3.set(neighbor("Established", 2))
    assert sessions_back([(r2, R1), (r3, R1)], before)() is not None


def test_no_peer_is_refused():
    with pytest.raises(AssertionError):
        sessions_before([], count=1)
    with pytest.raises(AssertionError):
        sessions_back([], {})


def test_a_session_down_before_the_restart_is_refused():
    for reply in (neighbor("Active", 0), "{}", "% no JSON"):
        with pytest.raises(AssertionError):
            noted(StandInRouter("r2", reply))


def test_new_sessions_pass():
    r2 = StandInRouter("r2", neighbor("Established", 1))
    r3 = StandInRouter("r3", neighbor("Established", 4))
    before = noted(r2, r3)
    r2.set(neighbor("Established", 2))
    r3.set(neighbor("Established", 5))
    assert sessions_back([(r2, R1), (r3, R1)], before)() is None


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
