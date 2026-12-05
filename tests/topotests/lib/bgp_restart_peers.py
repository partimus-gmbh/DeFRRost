# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The sessions that must come back after a restart of a router's daemons.

A check read at a peer after the restart of a router can read the peer's
state of before: until the peer has taken the end of the old session, it
answers with what the old session taught it, which equals the state the
test wants when the restart changed nothing. A restart helper therefore
takes the peers whose sessions with the restarted router must be new:
it notes each session before the restart (sessions_before(), which waits
until each is Established) and waits after the start until each peer has
established its session again (sessions_back()). Only then does a check
at a peer read what the new bgpd sent.

A peer is (router, address): router's neighbor address is the restarted
router.
"""

import json

from lib import topotest


def _neighbor(router, address):
    """router's answer about its neighbor address, {} where it has none,
    None where its answer is no JSON."""
    try:
        reply = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))
    except ValueError:
        return None
    return reply.get(address, {}) if isinstance(reply, dict) else None


def _session(got):
    "What tells one session from the next: its state and its count of established sessions."
    return {
        "state": got.get("bgpState"),
        "connections": got.get("connectionsEstablished", 0),
    }


def _label(router, address):
    return "%s %s" % (router.name, address)


def _wait(check, what, count):
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def sessions_before(peers, count=90):
    """Wait until each session of peers is Established, then note it: the
    sessions a restart must replace. peers must not be empty: a restart
    helper that is told of no session to wait for passes on the state
    the peers kept."""
    peers = list(peers)
    assert peers, "no session given to come back after the restart"
    noted = {}

    def check():
        for router, address in peers:
            got = _neighbor(router, address)
            if got is None:
                return "%s: no JSON" % _label(router, address)
            now = _session(got)
            if now["state"] != "Established" or now["connections"] < 1:
                return "%s: the session is %s before the restart" % (
                    _label(router, address),
                    now["state"],
                )
            noted[_label(router, address)] = now
        return None

    _wait(check, "the sessions before the restart", count)
    return dict(noted)


def sessions_back(peers, before):
    """A check: each session of peers is Established on a connection after
    the one noted in before (sessions_before()). A peer without a note, a
    reply without JSON, a neighbor the peer does not have and a session
    that is up on the old connection all answer, so the check passes only
    once every peer runs a new session."""
    peers = list(peers)
    assert peers, "no session given to come back after the restart"

    def check():
        for router, address in peers:
            label = _label(router, address)
            if label not in before:
                return "%s: no session noted before the restart" % label
            got = _neighbor(router, address)
            if got is None:
                return "%s: no JSON" % label
            now = _session(got)
            if now["state"] != "Established":
                return "%s: the session is %s" % (label, now["state"])
            if now["connections"] <= before[label]["connections"]:
                return "%s: still the session of before the restart: %s" % (
                    label,
                    now,
                )
        return None

    return check


def wait_sessions_back(peers, before, count=90):
    "Wait until sessions_back(peers, before) passes."
    _wait(sessions_back(peers, before), "the sessions after the restart", count)
