# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Unreachability is a family of the session like any other.

r1 (AS 65001) has IPv4 unicast and IPv4 unreachability toward r2, r2 (AS
65002) IPv6 unicast and IPv4 unreachability toward r1. Their only common
family is IPv4 unreachability.

- The session comes up at both, with IPv4 unreachability advertised and
  received at both.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from session import established, neighbor, start, wait_for

pytestmark = [pytest.mark.bgpd]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of unreach/."
    tgen = start(request, "unreach", ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def test_session_up(tgen):
    "Established at both: the sole common family is unreachability."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(established(tgen.gears["r1"], "10.0.1.2"), "r1's session")
    wait_for(established(tgen.gears["r2"], "10.0.1.1"), "r2's session")


def test_families_negotiated(tgen):
    "IPv4 unreachability advertised and received at both, nothing else."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name, address in (("r1", "10.0.1.2"), ("r2", "10.0.1.1")):
        caps = neighbor(tgen.gears[name], address).get("neighborCapabilities", {})
        multi = caps.get("multiprotocolExtensions", {})
        assert multi.get("ipv4Unreachability") == {
            "advertisedAndReceived": True
        }, "%s: %s" % (name, multi)
        both = [
            family
            for family, state in multi.items()
            if state.get("advertisedAndReceived")
        ]
        assert both == ["ipv4Unreachability"], "%s: common %s" % (name, both)
