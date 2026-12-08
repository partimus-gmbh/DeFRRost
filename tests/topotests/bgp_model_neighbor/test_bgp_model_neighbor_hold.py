#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The one decision per neighbor and commit (bgpd/bgp_session_hold.h), seen
at the other end (r2, classic) and in what r1's bgpd shows of the neighbor.

- One commit with admin-state disable, a text and a new remote-as: r2
  receives one NOTIFICATION, administrative shutdown with the text, and no
  Hard Reset while r1 does not offer the N-bit (graceful-restart
  notification false). With the N-bit, which r1 offers by the profile
  default, the same Cease arrives as a Hard Reset (RFC 8538 section 5.1).
  send-hard-reset-on-administrative-reset does not decide it: it is about
  the Cease "administrative reset" of a clear (bgp_notify_send_hard_reset()).
- A neighbor disabled before and after a commit that changes its remote-as
  and passive mode, then its update source, gets no action, and r1 shows the
  causes as the setters write them without a hold (peer_set_last_reset()):
  the last reset stays the shutdown, the cause while down is the last
  change's.
- A silent shutdown of the instance and the removal of a neighbor in one
  commit: r2 receives no NOTIFICATION.

The cases of sessions held in OpenSent or OpenConfirm, of a neighbor with
two connections and of the reason after the sender are in the unit
program tests/bgpd/test_bgp_session_hold.c: a classic router at the other
end cannot hold them.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import vtysh_lines, vtysh_ok
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
    backend,
    classic_peer,
    commit,
    established,
    loads_ok,
    neighbor,
    not_established,
    notifications,
    remove,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# The NOTIFICATION r2 shows (bgp_notify_code_str() and _subcode_str(), bgp_debug.c)
ADMIN_SHUTDOWN = "Cease/Administrative Shutdown"
# The reset causes r1 shows (peer_down_str[], bgp_fsm.c)
CAUSE_SHUTDOWN = "Admin. shutdown"
CAUSE_PASSIVE = "Passive config change"
CAUSE_SOURCE = "Update source change"
NEIGHBOR = "/neighbor[address='%s']" % R2


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def one_commit(r1, edits):
    """The edits (operation, path below /frr-bgp:bgp, data or None) of r1
    in one commit of the MD-CLI: it must succeed."""
    lines = ["/!md-cli", "edit-config exclusive"]
    for op, path, data in edits:
        line = "edit %s %s%s" % (op, BGP, path)
        if data is not None:
            line += " " + json.dumps({MODULE: data}, separators=(",", ":"))
        lines.append(line)
    lines += ["commit", "quit-config"]
    status, out = vtysh_lines(r1, lines)
    vtysh_ok(r1, "one commit of %d edits" % len(edits), status, out)
    assert "error" not in out.lower(), out


def cease_seen(r2, count, text, hard):
    """A check: r2 is down after count NOTIFICATIONs, the last an
    administrative shutdown with text, a Hard Reset or not (hard)."""

    def check():
        got = neighbor(r2, R1)
        if got.get("bgpState") == "Established":
            return "r2's session is still Established"
        if notifications(r2, R1) != count:
            return "r2 received %s NOTIFICATIONs, not %s" % (
                notifications(r2, R1),
                count,
            )
        seen = (
            got.get("lastNotificationReason"),
            got.get("lastShutdownDescription"),
            got.get("lastNotificationHardReset"),
        )
        if seen != (ADMIN_SHUTDOWN, text, hard):
            return "r2's last NOTIFICATION (reason, text, Hard Reset): %s" % (seen,)
        return None

    return check


def causes_are(r1, last, down):
    """A check: r1 shows r2 with the last reset cause last and the cause
    while down down."""

    def check():
        got = neighbor(r1, R2)
        if "lastResetDueTo" not in got:
            return "r1 shows no last reset of r2: %s" % got
        seen = (got.get("lastResetDueTo"), got.get("downLastResetDueTo"))
        if seen != (last, down):
            return "r1's causes of r2 (last reset, while down): %s" % (seen,)
        return None

    return check


def source_is(r1, name):
    "A check: r1's bgpd runs r2 with update source name (None: none)."

    def check():
        got = neighbor(r1, R2)
        if "bgpState" not in got:
            return "r1 shows no neighbor r2: %s" % got
        if got.get("updateSource") == name:
            return None
        return "r1 runs r2 with update source %s" % got.get("updateSource")

    return check


def remote_as_is(r1, number):
    "A check: r1's bgpd runs r2 with remote AS number."

    def check():
        got = neighbor(r1, R2).get("remoteAs")
        if got == number:
            return None
        return "r1 runs r2 with remote AS %s" % got

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_up_without_the_n_bit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_peer(r2, 65002)
    tree = dict(INSTANCE)
    tree["graceful-restart"] = {"notification": False}
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["neighbor"] = [{"address": R2, "remote-as": 65002}]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")


def test_one_cease_and_no_hard_reset_without_the_n_bit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    count = notifications(r2, R1)
    commit(
        r1,
        {
            "neighbor": [
                {
                    "address": R2,
                    "remote-as": "external",
                    "admin-state": "disable",
                    "shutdown-message": "maintenance",
                }
            ]
        },
    )
    wait_for(
        cease_seen(r2, count + 1, "maintenance", False),
        "r2 saw no single plain Cease",
    )


def test_one_cease_as_hard_reset_with_the_n_bit(tgen):
    "r1 offers the N-bit from the next OPEN on, the session comes up with it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"graceful-restart": {"notification": True}})
    remove(r1, NEIGHBOR + "/admin-state")
    wait_for(established(r2, R1), "r2 did not come back")
    count = notifications(r2, R1)
    commit(
        r1,
        {
            "neighbor": [
                {
                    "address": R2,
                    "admin-state": "disable",
                    "shutdown-message": "maintenance 2",
                }
            ]
        },
    )
    wait_for(
        cease_seen(r2, count + 1, "maintenance 2", True),
        "r2 saw no single Cease as Hard Reset",
    )


def test_a_neighbor_down_before_and_after_keeps_the_setters_causes(tgen):
    """r2 is disabled since the last case; its remote AS and passive change
    in one commit (the remote AS is applied first), then its update source.
    """
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(not_established(r1, R2), "r1's session to r2 is up")
    count = notifications(r2, R1)
    commit(
        r1,
        {
            "neighbor": [
                {
                    "address": R2,
                    "remote-as": 65012,
                    "transport": {"passive-mode": True},
                }
            ]
        },
    )
    wait_for(remote_as_is(r1, 65012), "r1 did not apply the new remote AS")
    wait_for(
        causes_are(r1, CAUSE_SHUTDOWN, CAUSE_PASSIVE),
        "r1 lost the cause of the passive change",
    )
    commit(
        r1,
        {"neighbor": [{"address": R2, "transport": {"source-interface": "r1-eth0"}}]},
    )
    wait_for(source_is(r1, "r1-eth0"), "r1 did not apply the update source")
    wait_for(
        causes_are(r1, CAUSE_SHUTDOWN, CAUSE_SOURCE),
        "r1 lost the cause of the update source change",
    )
    remove(r1, NEIGHBOR + "/transport/source-interface")
    wait_for(source_is(r1, None), "r1 kept the update source")
    assert notifications(r2, R1) == count, neighbor(r2, R1)


def test_a_silent_instance_shutdown_governs_a_removed_neighbor(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"neighbor": [{"address": R2, "remote-as": 65002}]})
    remove(r1, NEIGHBOR + "/transport/passive-mode")
    remove(r1, NEIGHBOR + "/admin-state")
    wait_for(established(r2, R1), "r2 did not come back")
    count = notifications(r2, R1)
    one_commit(
        r1,
        [
            (
                "merge",
                "",
                {"admin-state": "disable", "shutdown-sends-notification": False},
            ),
            ("remove", NEIGHBOR, None),
        ],
    )
    wait_for(not_established(r2, R1), "r2's session is still up")
    assert notifications(r2, R1) == count, neighbor(r2, R1)
