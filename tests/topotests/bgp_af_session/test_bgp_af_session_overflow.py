# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The overflow of a prefix limit belongs to the family whose limit tripped.

r2 (AS 65002) sends r1 (AS 65001) five IPv4 routes; r1 accepts three in
IPv4 unicast (no restart) and has IPv6 unicast with r2 too.

- The session trips IPv4's limit: r1 is over the limit and stays down.
- A limit in IPv6 unicast set and removed: r1 stays over the limit, the
  session stays down, r2 got no new session.
- IPv4's limit raised to 10: the session comes up once, r1 accepts the
  five routes.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from session import configure, established, neighbor, start, stat, wait_for

pytestmark = [pytest.mark.bgpd]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of overflow/."
    tgen = start(request, "overflow", ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def over_limit(tgen):
    "Whether r1 shows its neighbor over the limit."
    return neighbor(tgen.gears["r1"], "10.0.5.2").get("prefixesConfigExceedMax") is True


def test_overflow(tgen):
    "IPv4's limit trips: r1 is over the limit."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def check():
        return None if over_limit(tgen) else "r1 not over the limit"

    wait_for(check, "the overflow of IPv4")


def test_other_family_keeps_overflow(tgen):
    "IPv6's limit set and removed: still over the limit, no new session."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = stat(tgen.gears["r2"], "10.0.5.1", "connectionsEstablished")
    configure(
        r1,
        "router bgp 65001",
        "address-family ipv6 unicast",
        "neighbor 10.0.5.2 maximum-prefix 100",
    )
    family = (
        neighbor(r1, "10.0.5.2").get("addressFamilyInfo", {}).get("ipv6Unicast", {})
    )
    assert family.get("prefixAllowedMax") == 100, "IPv6's limit: %s" % family
    assert over_limit(tgen), "IPv6's limit ended IPv4's overflow"
    configure(
        r1,
        "router bgp 65001",
        "address-family ipv6 unicast",
        "no neighbor 10.0.5.2 maximum-prefix",
    )
    assert over_limit(tgen), "IPv6's removed limit ended IPv4's overflow"
    assert (
        stat(tgen.gears["r2"], "10.0.5.1", "connectionsEstablished") == before
    ), "a new session"


def test_own_limit_ends_overflow(tgen):
    "IPv4's limit raised: the session comes up once, five routes accepted."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = stat(tgen.gears["r2"], "10.0.5.1", "connectionsEstablished")
    configure(
        r1,
        "router bgp 65001",
        "address-family ipv4 unicast",
        "neighbor 10.0.5.2 maximum-prefix 10",
    )
    wait_for(established(r1, "10.0.5.2"), "r1's session")

    def check():
        family = (
            neighbor(r1, "10.0.5.2").get("addressFamilyInfo", {}).get("ipv4Unicast", {})
        )
        if family.get("acceptedPrefixCounter") != 5:
            return "accepted: %s" % family.get("acceptedPrefixCounter")
        return None

    wait_for(check, "the five routes")
    assert not over_limit(tgen), "still over the limit"
    assert (
        stat(tgen.gears["r2"], "10.0.5.1", "connectionsEstablished") == before + 1
    ), "not one new session"
