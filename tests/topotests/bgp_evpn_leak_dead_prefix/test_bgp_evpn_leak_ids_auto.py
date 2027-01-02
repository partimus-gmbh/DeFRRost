#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tenants with a domain id of D-PATH (RFC 10039) that import from each other on two
leaves: hosts reach a prefix that is there, and a prefix that is withdrawn goes from
every tenant. The ids are made of the L3VNIs. fabric.py has the leaves, the pairs and
what differs between them.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import cases, fabric

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PAIRS = (
    "unset",
    "crossed",
    "border",
    "borders",
    "everywhere",
    "direct",
    "own-ases",
    "borders-two-as",
    "everywhere-gateway-ip",
)
FABRIC = fabric.Fabric("mesh", PAIRS, ids="auto")


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(name="said", scope="module")
def fixture_said():
    """What the best path of the prefix of the pair "borders" says of its domains, by
    leaf and side."""
    tgen = get_topogen()
    fabric.all_there(tgen, FABRIC)
    assert fabric.quiet(tgen, FABRIC), "updates go on"
    out = {}
    for leaf in fabric.LEAVES:
        for side in fabric.sides("borders", leaf):
            for family in fabric.FAMILIES:
                shown = fabric.show(
                    tgen.gears[leaf],
                    "bgp vrf %s %s unicast %s"
                    % (
                        fabric.vrf("borders", side),
                        family,
                        fabric.prefix("borders", family),
                    ),
                )
                best = [
                    path
                    for path in shown["paths"]
                    if path.get("bestpath", {}).get("overall")
                ]
                out[(leaf, side, family)] = {
                    "string": best[0].get("dPath", {}).get("string"),
                    "origin": best[0].get("dPathOrigin"),
                    "looped": best[0].get("dPathLoopedBy"),
                    "kept": best[0].get("dPathNotAnnounced"),
                }
    return out


@pytest.fixture(name="seen", scope="module")
def fixture_seen(said):
    assert said
    return cases.withdraw_and_watch(get_topogen(), FABRIC)


@pytest.mark.parametrize("family", fabric.FAMILIES)
def test_route_says_which_tenant_it_was_in(said, family):
    "leaf3 has the prefix in s, leaf1 and leaf2 leak it to t, leaf4 has t alone."
    was_in_s = "%d:1:70" % fabric.vni("borders", "s")
    due = {
        ("leaf3", "s"): (None, "home"),
        ("leaf1", "s"): (None, "thisDomain"),
        ("leaf2", "s"): (None, "thisDomain"),
        ("leaf1", "t"): (was_in_s, "leakedHere"),
        ("leaf2", "t"): (was_in_s, "leakedHere"),
        ("leaf4", "t"): (was_in_s, "gateway"),
    }
    found = {
        place[:2]: (what["string"], what["origin"])
        for place, what in said.items()
        if place[2] == family
    }
    assert found == due
    assert not [place for place, what in said.items() if what["looped"] or what["kept"]]


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", FABRIC.pairs)
def test_hosts_reach_it(seen, pair, family):
    cases.hosts_reach_it(seen, pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", FABRIC.pairs)
def test_prefix_goes(seen, pair, family):
    cases.prefix_goes(seen, pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", FABRIC.pairs)
def test_traffic_does_not_go_round(seen, pair, family):
    cases.traffic_does_not_go_round(seen, pair, family)


def test_updates_end(seen):
    cases.updates_end(seen)
