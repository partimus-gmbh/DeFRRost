#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A changed remote-as of a dynamic neighbor's peer-group acts only on the
sessions it must. r1 (model) has the range 192.0.2.0/24 of G, r2 (classic,
AS 65002) and r3 (classic, AS 65003) connect to it every second.

A session stays where the new remote-as still accepts the AS its OPEN
gave, with the same kind and the same AS in r1's OPEN: no NOTIFICATION at
the remote, its count of established sessions the same, its uptime goes
on. Else the dynamic neighbor leaves (Cease "peer de-configured") and its
remote reconnects into the new value, accepted or refused by its OPEN.
The range re-pointed to another group that accepts both sessions is a
move: both stay, members of the new group. A restart of r1's bgpd with
the last tree ends where the live commits ended.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from dynamic_lib import (
    INSTANCE,
    R1,
    R2,
    R3,
    UNCONFIGURED,
    backend,
    classic_to,
    commit,
    dynamic,
    dynamic_count,
    group,
    loads_ok,
    neighbor,
    ranges,
    replace_ranges,
    restart_bgpd,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

RANGE = ("192.0.2.0/24", "G")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def remote_as(r1, value):
    "Commit the remote-as value of G."
    commit(r1, {"peer-group": [group("G", value)]})


def left(router, before):
    """A check: router's session to r1 of before (session()) ended, its
    first NOTIFICATION since then a Cease "peer de-configured" (a refused
    OPEN later adds others)."""
    first = {}

    def check():
        got = neighbor(router, R1)
        now = session(router, R1)
        if now["notes"] <= before["notes"]:
            return "%s: no NOTIFICATION from r1 since %s" % (router.name, before)
        if now["notes"] == before["notes"] + 1:
            first["reason"] = got.get("lastNotificationReason")
        if first.get("reason") not in (None, UNCONFIGURED):
            return "%s: the NOTIFICATION was %s" % (router.name, first["reason"])
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_both_come_up_with_external(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    data = dict(INSTANCE)
    data["peer-group"] = [group("G", "external")]
    data.update(ranges(RANGE))
    commit(r1, data)
    classic_to(r2, 65002)
    classic_to(r3, 65003)
    wait_for(dynamic(r1, R2), "r2 as a dynamic neighbor of external")
    wait_for(dynamic(r1, R3), "r3 as a dynamic neighbor of external")


# each step: the new remote-as of G, then which of r2 and r3 stay
STEPS = [
    ("65002", True, False),
    ("external", True, None),
    ("65003", False, True),
    ("auto", None, True),
    ("65002", True, False),
    ("external", True, None),
    ("internal", False, False),
    ("external", None, None),
]


@pytest.mark.parametrize("value,r2_stays,r3_stays", STEPS)
def test_a_remote_as_change_acts_only_where_it_must(tgen, value, r2_stays, r3_stays):
    """r2_stays and r3_stays: True the session stays, False it ends, None
    there was none before the change and it comes up now."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    remotes = ((r2, R2, r2_stays), (r3, R3, r3_stays))
    before = {}
    for router, address, stays in remotes:
        if stays:
            wait_for(dynamic(r1, address), "no session of %s before" % router.name)
        before[router.name] = session(router, R1)
    remote_as(r1, int(value) if value.isdigit() else value)
    for router, address, stays in remotes:
        if stays:
            wait_for(
                stays_up(router, R1, before[router.name]),
                "remote-as %s touched %s's session" % (value, router.name),
            )
        elif stays is False:
            wait_for(
                left(router, before[router.name]),
                "remote-as %s did not end %s's session" % (value, router.name),
            )
        else:
            wait_for(
                dynamic(r1, address),
                "%s did not come up under remote-as %s" % (router.name, value),
            )


def test_a_range_moved_to_a_group_that_accepts_keeps_the_sessions(tgen):
    """G and K both external: the range re-pointed to K is a move of both
    dynamic neighbors, as of a configured neighbor between groups."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    commit(r1, {"peer-group": [group("K", "external", description="moved")]})
    wait_for(dynamic(r1, R2), "r2 is not up before the move")
    wait_for(dynamic(r1, R3), "r3 is not up before the move")
    before2, before3 = session(r2, R1), session(r3, R1)
    replace_ranges(r1, ("192.0.2.0/24", "K"))
    wait_for(stays_up(r2, R1, before2), "the move touched r2's session")
    wait_for(stays_up(r3, R1, before3), "the move touched r3's session")
    reply = json.loads(r1.vtysh_cmd("show bgp peer-group K json"))
    assert "K" in reply, "no peer-group K: %s" % reply
    shown = reply["K"].get("dynamicRanges", {}).get("IPv4", {})
    assert shown.get("ranges") == ["192.0.2.0/24"], "the ranges of K: %s" % reply
    members = reply["K"].get("members", {})
    assert R2 in members and R3 in members, "the members of K: %s" % reply
    for address in (R2, R3):
        got = neighbor(r1, address)
        assert got.get("peerGroup") == "K", "r1's peer %s: %s" % (address, got)


def test_a_restart_ends_where_the_commits_ended(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    restart_bgpd(r1, peers=((r2, R1), (r3, R1)))
    wait_for(dynamic(r1, R2), "r2 after the restart")
    wait_for(dynamic(r1, R3), "r3 after the restart")
    wait_for(dynamic_count(r1, 2), "the count of r1 after the restart")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
