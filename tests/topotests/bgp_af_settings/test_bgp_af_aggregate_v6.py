# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
aggregate-address X:X::X:X/M acts in the family of its node: IPv6 unicast
or IPv6 labeled-unicast.

r1 has the network 2001:db8:50:1::/64 and the aggregate 2001:db8:50::/48 in
IPv6 unicast; the aggregate route is in r1's IPv6 unicast table.

- The same prefix given in IPv6 labeled-unicast with summary-only: it is
  labeled-unicast's, printed there; the aggregate of IPv6 unicast is left
  as it was (no summary-only).
- Removed in IPv6 labeled-unicast: the aggregate of IPv6 unicast stays,
  printed and in the table.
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

INSTANCE = "router bgp 65001"
UNICAST = "address-family ipv6 unicast"
LABELED = "address-family ipv6 labeled-unicast"
AGGREGATE = "aggregate-address 2001:db8:50::/48"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 alone, with its configuration of aggregate_v6/."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "aggregate_v6", "r1", "frr.conf")
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def aggregate_route(tgen):
    "A check: r1's IPv6 unicast table has the aggregate route."

    def check():
        route = vtysh_json(
            tgen.gears["r1"], "show bgp ipv6 unicast 2001:db8:50::/48 json"
        )
        if not route.get("paths"):
            return "no aggregate route in IPv6 unicast"
        return None

    return check


def labeled(tgen, line):
    "line in IPv6 labeled-unicast of r1."
    tgen.gears["r1"].vtysh_cmd(
        "configure terminal\n%s\n%s\n%s\n" % (INSTANCE, LABELED, line)
    )


def test_unicast_aggregate(tgen):
    "The aggregate of IPv6 unicast is made."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(aggregate_route(tgen), "the aggregate")


def test_labeled_unicast_has_its_own(tgen):
    """Given in IPv6 labeled-unicast, the aggregate is labeled-unicast's;
    IPv6 unicast keeps its own."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    labeled(tgen, AGGREGATE + " summary-only")

    unicast = family_block(r1, INSTANCE, UNICAST)
    assert AGGREGATE in (unicast or []), "IPv6 unicast: %s" % unicast
    lu = family_block(r1, INSTANCE, LABELED)
    assert AGGREGATE + " summary-only" in (lu or []), "labeled-unicast: %s" % lu


def test_labeled_unicast_removal_leaves_unicast(tgen):
    """Removed in IPv6 labeled-unicast: gone there, IPv6 unicast keeps its
    aggregate and the route."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    labeled(tgen, "no " + AGGREGATE)

    lu = family_block(r1, INSTANCE, LABELED) or []
    assert not any(line.startswith(AGGREGATE) for line in lu), (
        "labeled-unicast: %s" % lu
    )
    unicast = family_block(r1, INSTANCE, UNICAST)
    assert AGGREGATE in (unicast or []), "IPv6 unicast: %s" % unicast
    wait_for(aggregate_route(tgen), "the aggregate of IPv6 unicast")
