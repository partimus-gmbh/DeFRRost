# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A backdoor network (network A.B.C.D/M backdoor) gives the routes of its
prefix from peers the local distance (200) in zebra, and its removal gives
the external one (20) back, at once: the command tells zebra the route of
the prefix again (bgp_af_network_set(), bgp_af_network_unset()). Nothing
changes at the peer, so no best path selection would send it.

r1 (AS 65001) has the external neighbor r2 (AS 65002, 10.0.1.2), which
announces 10.70.1.0/24.

- network 10.70.1.0/24 backdoor at r1: r2's route at distance 200.
- no network 10.70.1.0/24: r2's route at distance 20 again.
- made and removed once more: the same.
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_settings_lib import family_block, vtysh_json, wait_for

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic BGP files and run-time text; most checks pin running-config blocks"
    ),
]

DEF = "router bgp 65001"
V4 = "address-family ipv4 unicast"
PREFIX = "10.70.1.0/24"
BACKDOOR = "network %s backdoor" % PREFIX


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of backdoor/."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "backdoor", name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def zebra_distance_is(tgen, prefix, distance):
    "A check: r1's zebra holds the bgp route of prefix with distance."

    def check():
        routes = vtysh_json(tgen.gears["r1"], "show ip route %s json" % prefix)
        entries = [e for e in routes.get(prefix, []) if e.get("protocol") == "bgp"]
        if not entries:
            return "no bgp route of %s in zebra" % prefix
        got = entries[0].get("distance")
        if got != distance:
            return "%s has distance %s, not %s" % (prefix, got, distance)
        return None

    return check


def r1_networks(tgen):
    "The network lines of r1's IPv4 unicast block."
    block = family_block(tgen.gears["r1"], DEF, V4) or []
    return [line for line in block if line.startswith("network")]


def backdoor(tgen, on):
    "r1's network of PREFIX made with backdoor (on) or removed."
    tgen.gears["r1"].vtysh_cmd(
        "configure terminal\n%s\n%s\n%s\n"
        % (DEF, V4, BACKDOOR if on else "no network %s" % PREFIX)
    )
    assert r1_networks(tgen) == ([BACKDOOR] if on else []), r1_networks(tgen)


def test_converged(tgen):
    "r2's route is in r1's zebra with the external distance."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(zebra_distance_is(tgen, PREFIX, 20), "r2's route")


def test_backdoor_made_and_removed(tgen):
    """The backdoor network gives r2's route the local distance in zebra,
    its removal the external one, twice."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for _ in range(2):
        backdoor(tgen, True)
        wait_for(zebra_distance_is(tgen, PREFIX, 200), "the backdoor network made")
        backdoor(tgen, False)
        wait_for(zebra_distance_is(tgen, PREFIX, 20), "the backdoor network removed")
