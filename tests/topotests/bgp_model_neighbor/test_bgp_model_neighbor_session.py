#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a commit does to the sessions of the model's neighbors, seen at the
other end (r2 and r3, classic).

- remote-as auto takes an iBGP OPEN (r3 in r1's AS) and an eBGP OPEN (r2),
  and an unrelated commit afterwards leaves both sessions: the OPEN
  rewrote the peer's AS, and r1 compares the configured mode, not it.
- A move between two peer-groups of equal values keeps the session (r2's
  uptime grows), and what reads the group sees the move: the update
  groups of r1 and `clear bgp peer-group H`.
- One commit with admin-state disable, a shutdown text and a new
  remote-as: r2 receives one NOTIFICATION, administrative shutdown, with
  the text.
- A text change while disabled or while enabled sends nothing, and a text
  of 255 bytes (127 two-byte characters and one more) arrives whole.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    R3,
    backend,
    classic,
    classic_peer,
    commit,
    established,
    loads_ok,
    neighbor,
    notifications,
    remove,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# The NOTIFICATION r2 shows (bgp_notify_code_str() and _subcode_str(), bgp_debug.c)
ADMIN_SHUTDOWN = "Cease/Administrative Shutdown"
# 255 bytes of UTF-8 in 128 characters, and how r2 shows them (zlog_sanitize())
LONGEST = "é" * 127 + "x"
LONGEST_SHOWN = "\\xc3\\xa9" * 127 + "x"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def update_groups(r1):
    """The peers of each IPv4 unicast update group of r1, as sets of
    addresses (show bgp ipv4 unicast update-groups json)."""
    reply = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast update-groups json"))
    groups = []
    for group in reply.get("default", {}).values():
        peers = set()
        for subgroup in group.get("subGroup", []):
            peers.update(subgroup.get("peers", []))
        groups.append(peers)
    return groups


def grouped(r1, together):
    "A check: r2 and r3 are in one update group of r1 (together) or in two."

    def check():
        groups = update_groups(r1)
        same = any(R2 in peers and R3 in peers for peers in groups)
        both = all(any(addr in peers for peers in groups) for addr in (R2, R3))
        if both and same == together:
            return None
        return "r1's update groups: %s" % groups

    return check


def shutdown_seen(r2, count, text):
    "A check: r2 is down after count NOTIFICATIONs, the last a shutdown with text."

    def check():
        got = neighbor(r2, R1)
        if got.get("bgpState") == "Established":
            return "r2's session is still Established"
        if notifications(r2, R1) != count:
            return "r2 received %s NOTIFICATIONs, not %s" % (
                notifications(r2, R1),
                count,
            )
        reason = got.get("lastNotificationReason")
        shown = got.get("lastShutdownDescription")
        if reason != ADMIN_SHUTDOWN or shown != text:
            return "r2's last NOTIFICATION: %s %r" % (reason, shown)
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_remote_as_auto_takes_an_ibgp_and_an_ebgp_open(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    classic_peer(r2, 65002)
    classic_peer(r3, 65001)
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["neighbor"] = [
        {"address": R2, "remote-as": "auto"},
        {"address": R3, "remote-as": "auto"},
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 (eBGP) never reached r1")
    wait_for(established(r3, R1), "r3 (iBGP) never reached r1")


def test_an_unrelated_commit_after_the_opens_leaves_both(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    commit(r1, {"update-group-coalesce-time": 1200})
    wait_for(stays_up(r2, R1, before2), "the commit touched r2's session")
    wait_for(stays_up(r3, R1, before3), "the commit touched r3's session")


def test_a_move_between_equal_groups_keeps_the_session(tgen):
    """r3 becomes external too, so r2 and r3 share an update group while
    both are in G. Moving r2 to H splits them and leaves r2's session."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    classic(r3, "no router bgp 65001\n")
    classic_peer(r3, 65003)
    wait_for(established(r3, R1), "r3 (now eBGP) never reached r1")
    equal = {"remote-as": "external", "timers": {"connect-retry": 1}}
    commit(
        r1,
        {
            "peer-group": [dict(equal, name="G"), dict(equal, name="H")],
            "neighbor": [
                {"address": R2, "peer-group": "G"},
                {"address": R3, "peer-group": "G"},
            ],
        },
    )
    wait_for(grouped(r1, True), "r2 and r3 are not in one update group in G")
    before2 = session(r2, R1)
    commit(r1, {"neighbor": [{"address": R2, "peer-group": "H"}]})
    wait_for(stays_up(r2, R1, before2), "the move touched r2's session")
    wait_for(grouped(r1, False), "the update groups did not see the move")
    assert neighbor(r1, R2).get("peerGroup") == "H", neighbor(r1, R2)


def test_clear_by_peer_group_sees_the_move(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    r1.vtysh_cmd("clear bgp peer-group H")

    def cleared():
        if notifications(r2, R1) == before2["notes"] + 1:
            return None
        return "r2 received %s NOTIFICATIONs" % notifications(r2, R1)

    wait_for(cleared, "clear bgp peer-group H did not reach r2")
    wait_for(stays_up(r3, R1, before3), "clear bgp peer-group H reached r3 (in G)")
    wait_for(established(r2, R1), "r2 did not come back")


def test_one_commit_sends_one_cease_with_the_text(tgen):
    """admin-state disable, the text and remote-as 65002 instead of auto,
    in one commit."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    wait_for(established(r2, R1), "r2 is not up")
    count = notifications(r2, R1)
    commit(
        r1,
        {
            "neighbor": [
                {
                    "address": R2,
                    "remote-as": 65002,
                    "admin-state": "disable",
                    "shutdown-message": "maintenance",
                }
            ]
        },
    )
    wait_for(shutdown_seen(r2, count + 1, "maintenance"), "r2 saw no single Cease")
    # r2 keeps connecting, r1 closes each connection: still one, 3 s later
    before3 = session(r3, R1)
    wait_for(stays_up(r3, R1, before3), "r3's session changed")
    assert notifications(r2, R1) == count + 1, neighbor(r2, R1)


def test_text_changes_send_nothing(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    count = notifications(r2, R1)
    path = "/neighbor[address='%s']" % R2
    # disabled: another text, then none
    commit(r1, {"neighbor": [{"address": R2, "shutdown-message": "maintenance 2"}]})
    remove(r1, path + "/shutdown-message")
    # enabled again: the start sends nothing either
    remove(r1, path + "/admin-state")
    wait_for(established(r2, R1), "r2 did not come back")
    assert notifications(r2, R1) == count, neighbor(r2, R1)
    # enabled: a text, then none
    before = session(r2, R1)
    commit(r1, {"neighbor": [{"address": R2, "shutdown-message": "planned"}]})
    wait_for(stays_up(r2, R1, before), "a text while enabled touched r2's session")
    before = session(r2, R1)
    remove(r1, path + "/shutdown-message")
    wait_for(stays_up(r2, R1, before), "removing the text touched r2's session")


def test_a_text_of_255_bytes_arrives_whole(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    count = notifications(r2, R1)
    commit(
        r1,
        {
            "neighbor": [
                {"address": R2, "admin-state": "disable", "shutdown-message": LONGEST}
            ]
        },
    )
    wait_for(shutdown_seen(r2, count + 1, LONGEST_SHOWN), "r2 saw no whole text")
    path = "/neighbor[address='%s']" % R2
    remove(r1, path + "/admin-state")
    wait_for(established(r2, R1), "r2 did not come back")
