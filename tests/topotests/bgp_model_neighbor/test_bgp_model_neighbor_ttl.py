#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The unit ebgp-multihop with ttl-security-hops of the model's neighbors: it
resolves from the nearest layer that sets either of the two, and r1 moves from
one arm to the other by removing the old arm first, in both directions. Seen at
the other routers:

- r2 (classic) runs ttl-security hops 1: it sends with TTL 255 and takes
  only TTL 255. Its session to r1 is up only while r1 sends with TTL 255
  (ebgp-multihop 255 or ttl-security).
- r3 (classic) runs ebgp-multihop 254: it sends with TTL 254 and takes any
  TTL. Its session to r1 comes up only while r1 does not ask for TTL 255
  (no ttl-security-hops 1). Where r1 asks for it, r1's kernel drops r3's
  segments (TcpExtTCPMinTTLDrop of r1 grows) and r1's session to r3 never
  reaches Established. "Kept out" is read at r1 (its session to r3 and
  its kernel's drops), and "comes up" at both ends.

r2 and r3 are passive: only r1 connects. Where one end drops the other's
segments, a connection half opens: the TCP handshake passes (a listener
answers with TTL 255, bgp_socket()), and the end that drops waits in
OpenSent or OpenConfirm for an answer that never comes, while r1's reset
of the connection never reaches it (r1's TCP waits for ACKs that are
dropped, or r1 sends with a TTL the other end drops). A passive router
holds such a connection only as the accepted one, and r1's next
connection replaces it (bgp_accept()). A connection the classic router
opened itself, or one it took to Established, wins the collision against
r1's next connection (bgp_collision_detect()) until its hold time runs
out: the step after one that keeps a router out would wait for that, not
for r1.

Both are members of r1's peer-group G. The group's arm is installed
first, then r3 sets the other arm itself, and removes it again: both
directions, the session at r3 each time, r2's session untouched by r3's
changes. A change of the hop count of ttl-security only moves the
socket's minimum TTL: r2's session stays.
"""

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

GROUP = "/peer-group[name='G']"
R3_PATH = "/neighbor[address='%s']" % R3
# The NOTIFICATION of a reset by a configuration change (bgp_debug.c)
CONFIG_CHANGE = "Cease/Other Configuration Change"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def min_ttl_drops(router):
    """TcpExtTCPMinTTLDrop of router's kernel: the TCP segments it dropped
    because their TTL was below the IP_MINTTL of their socket."""
    lines = router.cmd_raises("cat /proc/net/netstat").splitlines()
    for names, values in zip(lines[::2], lines[1::2]):
        if names.startswith("TcpExt:"):
            row = dict(zip(names.split()[1:], values.split()[1:]))
            return int(row["TCPMinTTLDrop"])
    raise AssertionError("%s: no TcpExt line in /proc/net/netstat" % router.name)


def kept_out(r1, drops):
    """A check: r1's session to r3 is not Established and r1 dropped two
    more of r3's segments by their TTL than drops (r3 keeps sending)."""

    def check():
        if neighbor(r1, R3).get("bgpState") == "Established":
            return "r1's session to r3 is Established"
        now = min_ttl_drops(r1)
        if now < drops + 2:
            return "r1 dropped %s segments by their TTL since" % (now - drops)
        return None

    return check


def up(r1, r3):
    "A check: the session between r1 and r3 is Established at both ends."

    def check():
        return established(r1, R3)() or established(r3, R1)()

    return check


def one_reset(router, before):
    """A check: router received one NOTIFICATION more than before (a
    session()), a configuration change, and is Established again."""

    def check():
        got = neighbor(router, R1)
        if notifications(router, R1) != before["notes"] + 1:
            return "%s received %s NOTIFICATIONs, %s before" % (
                router.name,
                notifications(router, R1),
                before["notes"],
            )
        if got.get("lastNotificationReason") != CONFIG_CHANGE:
            return "%s's last NOTIFICATION: %s" % (
                router.name,
                got.get("lastNotificationReason"),
            )
        if got.get("bgpState") != "Established":
            return "%s's session is %s" % (router.name, got.get("bgpState"))
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_group_multihop_reaches_both(tgen):
    "G's ebgp-multihop 255, installed first: r1 sends with TTL 255."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    classic_peer(
        r2,
        65002,
        " neighbor %s ttl-security hops 1\n neighbor %s passive\n" % (R1, R1),
    )
    classic_peer(
        r3,
        65003,
        " neighbor %s ebgp-multihop 254\n neighbor %s passive\n" % (R1, R1),
    )
    tree = dict(INSTANCE)
    tree["peer-group"] = [
        {
            "name": "G",
            "remote-as": "external",
            "timers": {"connect-retry": 1},
            "ebgp-multihop": 255,
        }
    ]
    tree["neighbor"] = [
        {"address": R2, "peer-group": "G"},
        {"address": R3, "peer-group": "G"},
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 (takes only TTL 255) never reached r1")
    wait_for(up(r1, r3), "r3 never reached r1")


def test_ttl_security_of_the_neighbor_over_the_group_multihop(tgen):
    """r3's own ttl-security-hops 1 replaces G's ebgp-multihop: one reset
    at r3, then r1 drops r3's TTL 254. r2 is not touched."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    drops = min_ttl_drops(r1)
    commit(r1, {"neighbor": [{"address": R3, "ttl-security-hops": 1}]})

    def told():
        if notifications(r3, R1) != before3["notes"] + 1:
            return "r3 received %s NOTIFICATIONs, %s before" % (
                notifications(r3, R1),
                before3["notes"],
            )
        reason = neighbor(r3, R1).get("lastNotificationReason")
        return None if reason == CONFIG_CHANGE else "r3 was told %s" % reason

    wait_for(told, "r3 got no single configuration change")
    wait_for(kept_out(r1, drops), "r1 does not ask r3 for TTL 255")
    wait_for(stays_up(r2, R1, before2), "r3's change touched r2's session")


def test_back_to_the_group_multihop(tgen):
    "Without its own arm r3 resolves G's ebgp-multihop again: r3 comes up."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2 = session(r2, R1)
    remove(r1, R3_PATH + "/ttl-security-hops")
    wait_for(up(r1, r3), "r3 did not come back under G's multihop")
    wait_for(stays_up(r2, R1, before2), "r3's change touched r2's session")


def test_the_group_moves_to_ttl_security(tgen):
    """G drops ebgp-multihop (r2 loses TTL 255, r3 is told once), then
    takes ttl-security-hops 1: r2 comes up, r3 is kept out."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before3 = session(r3, R1)
    remove(r1, GROUP + "/ebgp-multihop")
    wait_for(one_reset(r3, before3), "r3 was not reset once to TTL 1")
    drops = min_ttl_drops(r1)
    commit(r1, {"peer-group": [{"name": "G", "ttl-security-hops": 1}]})
    wait_for(established(r2, R1), "r2 did not come up under G's ttl-security")
    wait_for(kept_out(r1, drops), "r1 does not ask r3 for TTL 255")


def test_multihop_of_the_neighbor_over_the_group_ttl_security(tgen):
    "r3's own ebgp-multihop 255 replaces G's ttl-security: r3 comes up."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2 = session(r2, R1)
    commit(r1, {"neighbor": [{"address": R3, "ebgp-multihop": 255}]})
    wait_for(up(r1, r3), "r3 did not come up with its own multihop")
    wait_for(stays_up(r2, R1, before2), "r3's change touched r2's session")


def test_back_to_the_group_ttl_security(tgen):
    "Without its own arm r3 resolves G's ttl-security again: r3 is told once, kept out."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    drops = min_ttl_drops(r1)
    remove(r1, R3_PATH + "/ebgp-multihop")

    def told():
        if notifications(r3, R1) == before3["notes"] + 1:
            return None
        return "r3 received %s NOTIFICATIONs, %s before" % (
            notifications(r3, R1),
            before3["notes"],
        )

    wait_for(told, "r3 got no single NOTIFICATION")
    wait_for(kept_out(r1, drops), "r1 does not ask r3 for TTL 255 again")
    wait_for(stays_up(r2, R1, before2), "r3's change touched r2's session")


def test_a_new_hop_count_of_ttl_security_keeps_the_sessions(tgen):
    """G's ttl-security-hops 2: r1 takes TTL 254 and up, so r3 comes up,
    and r2's session stays (only the socket's minimum moves)."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2 = session(r2, R1)
    commit(r1, {"peer-group": [{"name": "G", "ttl-security-hops": 2}]})
    wait_for(up(r1, r3), "r3 did not come up under 2 hops")
    wait_for(stays_up(r2, R1, before2), "a new hop count reset r2's session")
