# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The OPEN advertises addpath send (TX) per family, where that family has a
send type.

r1 (AS 65001) and r2 (AS 65002) have IPv4 and IPv6 unicast. r2 sends all
paths to r1 in IPv4 unicast only.

- r2's OPEN has TX in IPv4 unicast, not in IPv6 unicast: r1 received TX in
  IPv4 only, r2 advertised it in IPv4 only.
- All paths in IPv6 too (the session restarts): TX in both.
- All paths removed in IPv4: TX in IPv6 only.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from session import configure, neighbor, start, wait_for

pytestmark = [pytest.mark.bgpd]

FAMILIES = ("ipv4Unicast", "ipv6Unicast")


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of open_addpath/."
    tgen = start(request, "open_addpath", ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def tx_is(tgen, want):
    """A check: the session is up and, per family of want (True or False),
    r1 received TX and r2 advertised it."""

    def check():
        got = {}
        for name, address, key in (
            ("r1", "10.0.2.2", "txReceived"),
            ("r2", "10.0.2.1", "txAdvertised"),
        ):
            peer = neighbor(tgen.gears[name], address)
            if peer.get("bgpState") != "Established":
                return "%s: %s" % (name, peer.get("bgpState"))
            addpath = peer.get("neighborCapabilities", {}).get("addPath", {})
            for family in FAMILIES:
                got[(name, family)] = addpath.get(family, {}).get(key) is True
        wanted = {
            (name, family): want[family] for name in ("r1", "r2") for family in FAMILIES
        }
        if got != wanted:
            return "TX %s, not %s" % (got, wanted)
        return None

    return check


def test_tx_where_set(tgen):
    "TX in IPv4 only."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(
        tx_is(tgen, {"ipv4Unicast": True, "ipv6Unicast": False}),
        "TX of the first OPEN",
    )


def test_tx_in_both(tgen):
    "All paths in IPv6 too: TX in both."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    configure(
        tgen.gears["r2"],
        "router bgp 65002",
        "address-family ipv6 unicast",
        "neighbor 10.0.2.1 addpath-tx-all-paths",
    )
    wait_for(
        tx_is(tgen, {"ipv4Unicast": True, "ipv6Unicast": True}),
        "TX with IPv6 all paths",
    )


def test_tx_removed_in_one(tgen):
    "All paths removed in IPv4: TX in IPv6 only."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    configure(
        tgen.gears["r2"],
        "router bgp 65002",
        "address-family ipv4 unicast",
        "no neighbor 10.0.2.1 addpath-tx-all-paths",
    )
    wait_for(
        tx_is(tgen, {"ipv4Unicast": False, "ipv6Unicast": True}),
        "TX with IPv4 all paths removed",
    )
