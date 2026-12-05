# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The overflow of a prefix limit ends with the family whose limit tripped.

r2 (AS 65002) sends r1 (AS 65001) five IPv4 routes; r1 accepts three in
IPv4 unicast (no restart) and has IPv6 unicast with r2 too.

- The session trips IPv4's limit: r1 is over the limit and stays down.
- IPv4 deactivated at r1, its limit kept: the session comes up with IPv6
  alone, r1 is no longer over the limit, as a new session (clear bgp)
  with that configuration.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from session import configure, established, neighbor, start, stat, wait_for

pytestmark = [pytest.mark.bgpd]

R2 = "10.0.7.2"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of overflow_family/."
    tgen = start(request, "overflow_family", ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def over_limit(tgen):
    "Whether r1 shows its neighbor over the limit."
    return neighbor(tgen.gears["r1"], R2).get("prefixesConfigExceedMax") is True


def ipv6_alone(tgen):
    """A check: r1's session is Established with IPv6 unicast alone, not
    over the limit."""

    def check():
        peer = neighbor(tgen.gears["r1"], R2)
        if peer.get("bgpState") != "Established":
            return "r1's session is %s" % peer.get("bgpState")
        mp = peer.get("neighborCapabilities", {}).get("multiprotocolExtensions", {})
        families = sorted(
            family for family, state in mp.items() if state.get("advertisedAndReceived")
        )
        if families != ["ipv6Unicast"]:
            return "r1 exchanges %s" % families
        if over_limit(tgen):
            return "r1 is over the limit"
        return None

    return check


def test_overflow(tgen):
    "IPv4's limit trips: r1 is over the limit."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def check():
        return None if over_limit(tgen) else "r1 not over the limit"

    wait_for(check, "the overflow of IPv4")


def test_deactivation_ends_overflow(tgen):
    "IPv4 deactivated, its limit kept: the session comes up with IPv6 alone."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    configure(
        r1,
        "router bgp 65001",
        "address-family ipv4 unicast",
        "no neighbor %s activate" % R2,
    )
    wait_for(ipv6_alone(tgen), "the session after IPv4 went")

    # a new session with the same configuration
    count = stat(r1, R2, "connectionsEstablished")
    r1.vtysh_cmd("clear bgp %s" % R2)

    def newer():
        if stat(r1, R2, "connectionsEstablished") <= count:
            return "r1 still has session %s" % count
        return established(r1, R2)()

    wait_for(newer, "no new session")
    wait_for(ipv6_alone(tgen), "a new session")
