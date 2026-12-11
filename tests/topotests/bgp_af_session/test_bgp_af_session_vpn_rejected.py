# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The prefix limit with the rejected routes counted (force) counts them in
IPv4 VPN too, where the routes of each RD are in a table of their own.

r2 (AS 65002) sends r1 (AS 65001) five IPv4 VPN routes in two RDs; r1
keeps them before its policy (soft-reconfiguration inbound), which
rejects three (10.98.0.0/16): r1 accepts two.

- A limit of 5 with the rejected counted: 5 routes, not over it, the
  session stays.
- A limit of 4 with the rejected counted: over it, r1 ends the session.
  A count that walks the table of the RDs, which holds no route, finds
  none rejected: 2 routes, and the session would stay.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from session import (
    af_delete,
    af_merge,
    configure,
    established,
    neighbor,
    start,
    stat,
    wait_for,
)

pytestmark = [pytest.mark.bgpd]

R2 = "10.0.8.2"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of vpn_rejected/."
    tgen = start(request, "vpn_rejected", ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def over_limit(tgen):
    "Whether r1 shows its neighbor over the limit."
    return neighbor(tgen.gears["r1"], R2).get("prefixesConfigExceedMax") is True


def limit(tgen, count):
    "r1's limit of count in IPv4 VPN, the rejected routes counted."
    limits = {"maximum": count, "count-rejected-routes": True}
    configure(tgen.gears["r1"], af_merge(R2, "ipv4-vpn", {"prefix-limit": limits}))


def test_two_accepted(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_for(established(r1, R2), "r1's session")

    def check():
        family = neighbor(r1, R2).get("addressFamilyInfo", {}).get("ipv4Vpn", {})
        got = family.get("acceptedPrefixCounter")
        return None if got == 2 else "r1 accepts %s IPv4 VPN routes" % got

    wait_for(check, "the two routes the policy accepts")


def test_limit_of_five_holds(tgen):
    "Five routes counted against a limit of 5: the session stays."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    sent = stat(r1, R2, "notificationsSent")
    limit(tgen, 5)
    assert not over_limit(tgen), "over a limit of 5"
    assert established(r1, R2)() is None, "the session went"
    assert stat(r1, R2, "notificationsSent") == sent, "a NOTIFICATION"


def test_limit_of_four_trips(tgen):
    "Five routes counted against a limit of 4: r1 ends the session."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    limit(tgen, 4)

    def check():
        return None if over_limit(tgen) else "r1 not over the limit"

    wait_for(check, "the rejected routes counted")
