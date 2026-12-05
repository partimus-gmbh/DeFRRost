#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Settings of a family the session with r2 did not negotiate (they act at the
activation). r2 (classic, AS 65002, passive) exchanges IPv4 unicast only with
r1 and sends 203.0.113.0/24.

- IPv6 unicast disabled at r1: its weight, site-of-origin and
  keep-pre-policy-routes change in one commit; r2's session stays (no
  Cease) and r2 receives no ROUTE-REFRESH.
- The same toward r2 without capabilities (dont-capability-negotiate: no
  route refresh, IPv4 unicast only): no Cease.
- IPv6 unicast enabled at r1 but not at r2 (active, not negotiated): its
  settings change, r2 receives no ROUTE-REFRESH and its session stays;
  r1 runs with the new values.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_af_lib import (
    R1,
    R2,
    after_change,
    backend,
    classic,
    classic_peer,
    established,
    family_lines,
    loads_ok,
    path_from,
    put,
    session,
    start,
    stat,
    stays_up,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "203.0.113.0/24"
V6 = "address-family ipv6 unicast"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def soo(local):
    "A site-of-origin of the YANG, 65002:local."
    return {"as2": {"global-admin": 65002, "local-admin": local}}


def tree(v6):
    "r1's tree: r2 in IPv4 unicast, IPv6 unicast with the leaves v6."
    return tree_of(
        [
            {
                "address": R2,
                "remote-as": 65002,
                "address-family": {"ipv4-unicast": {}, "ipv6-unicast": v6},
            }
        ]
    )


def quiet_commit(r1, r2, v6, what):
    """Commit v6 for r2's IPv6 unicast: r2's session stays the same one and
    r2 receives no ROUTE-REFRESH meanwhile."""
    before = session(r2, R1)
    refreshes = stat(r2, R1, "routeRefreshRecv")
    put(r1, tree(v6))
    wait_for(stays_up(r2, R1, before), "%s: the session changed" % what)
    got = stat(r2, R1, "routeRefreshRecv")
    assert got == refreshes, "%s: r2 received %d ROUTE-REFRESHes" % (
        what,
        got - refreshes,
    )


def again(r2, before):
    """A check: r2's session to r1 is Established again, a later one than
    before (session()): r2 changed its own side and reset it."""

    def check():
        now = session(r2, R1)
        if now["connections"] <= before["connections"]:
            return "r2: still the session of %s" % before
        return established(r2, R1)()

    return check


def capabilities(r2, send):
    """r2 sends its capabilities to r1 (send) or none
    (dont-capability-negotiate) from its next session on, and starts it:
    the flag acts on no session (peer_change_none), so r2 clears its own
    (clear bgp, a Cease from r2). Waits for the new session."""
    before = session(r2, R1)
    classic(
        r2,
        "router bgp 65002\n %sneighbor %s dont-capability-negotiate\n"
        % ("no " if send else "", R1),
    )
    r2.vtysh_cmd("clear bgp %s" % R1)
    wait_for(
        again(r2, before),
        "r2 did not come back %s capabilities" % ("with" if send else "without"),
    )


def runs_with(r1, lines):
    "A check: r1's IPv6 unicast block has each of lines (show bgp state-text)."

    def check():
        got = family_lines(r1, V6)
        missing = [line for line in lines if line not in got]
        return None if not missing else "%s: %s missing in %s" % (V6, missing, got)

    return check


def test_the_session_comes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    classic_peer(
        r2,
        65002,
        R1,
        " neighbor %s passive\n"
        " address-family ipv4 unicast\n"
        "  network %s\n"
        " exit-address-family\n" % (R1, PREFIX),
    )
    put(r1, tree({"admin-state": "disable"}))
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(
        lambda: None if path_from(r1, PREFIX, R2) else "no %s from r2" % PREFIX,
        "r2's route",
    )


def test_a_disabled_family_resets_nothing(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    quiet_commit(
        r1,
        r2,
        {
            "admin-state": "disable",
            "weight": 100,
            "site-of-origin": soo(7),
            "keep-pre-policy-routes": True,
        },
        "IPv6 disabled",
    )


def test_a_disabled_family_toward_a_peer_without_refresh(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    capabilities(r2, False)
    quiet_commit(
        r1,
        r2,
        {"admin-state": "disable", "weight": 200, "site-of-origin": soo(8)},
        "IPv6 disabled, no route refresh",
    )
    quiet_commit(
        r1,
        r2,
        {
            "admin-state": "disable",
            "weight": 200,
            "site-of-origin": soo(8),
            "keep-pre-policy-routes": True,
        },
        "IPv6 storage, no route refresh",
    )
    capabilities(r2, True)


def test_an_active_family_not_negotiated(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    # r1 activates IPv6 unicast, r2 does not: the session starts again
    before = session(r2, R1)
    put(r1, tree({"admin-state": "enable", "weight": 200, "site-of-origin": soo(8)}))
    after_change(r2, R1, before, True)
    quiet_commit(
        r1,
        r2,
        {
            "admin-state": "enable",
            "weight": 300,
            "site-of-origin": soo(9),
            "keep-pre-policy-routes": True,
        },
        "IPv6 active, not negotiated",
    )
    wait_for(
        runs_with(
            r1,
            [
                "neighbor %s weight 300" % R2,
                "neighbor %s soo 65002:9" % R2,
                "neighbor %s soft-reconfiguration inbound" % R2,
            ],
        ),
        "r1 does not run with the new IPv6 settings",
    )
