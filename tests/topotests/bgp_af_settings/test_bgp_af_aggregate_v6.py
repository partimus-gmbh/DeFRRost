# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An aggregate of IPv6 acts in the family it is configured in: IPv6 unicast
or IPv6 labeled-unicast.

r1 has the network 2001:db8:50:1::/64 and the aggregate 2001:db8:50::/48 in
IPv6 unicast; the aggregate route is in r1's IPv6 unicast table.

- The same prefix given in IPv6 labeled-unicast with summary-only: the
  aggregate of IPv6 unicast is left as it was, its route there and the
  network's route not suppressed.
- Removed in IPv6 labeled-unicast: the aggregate of IPv6 unicast stays,
  in the table.
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_settings_lib import bgp_merge, bgp_xpath, vtysh_json, wait_for
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

AGGREGATE = "2001:db8:50::/48"
NETWORK = "2001:db8:50:1::/64"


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


def network_not_suppressed(tgen):
    "A check: the network's route in IPv6 unicast is there, not suppressed."

    def check():
        route = vtysh_json(tgen.gears["r1"], "show bgp ipv6 unicast %s json" % NETWORK)
        paths = route.get("paths", [])
        if not paths:
            return "no route of %s in IPv6 unicast" % NETWORK
        if any(path.get("suppressed") for path in paths):
            return "%s suppressed in IPv6 unicast" % NETWORK
        return None

    return check


def test_unicast_aggregate(tgen):
    "The aggregate of IPv6 unicast is made."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(aggregate_route(tgen), "the aggregate")
    wait_for(network_not_suppressed(tgen), "the network's route")


def test_labeled_unicast_has_its_own(tgen):
    """Given in IPv6 labeled-unicast with summary-only, the aggregate is
    labeled-unicast's; IPv6 unicast keeps its own, without summary-only."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    entry = {"prefix": AGGREGATE, "summary-only": True}
    bgp_merge(
        tgen.gears["r1"],
        {"address-family": {"ipv6-labeled-unicast": {"aggregate": [entry]}}},
    )
    wait_for(aggregate_route(tgen), "the aggregate of IPv6 unicast")
    wait_for(network_not_suppressed(tgen), "the network's route")


def test_labeled_unicast_removal_leaves_unicast(tgen):
    """Removed in IPv6 labeled-unicast: IPv6 unicast keeps its aggregate and
    the route."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    edit_ok(
        tgen.gears["r1"],
        "remove",
        bgp_xpath()
        + "/address-family/ipv6-labeled-unicast/aggregate[prefix='%s']" % AGGREGATE,
    )
    wait_for(aggregate_route(tgen), "the aggregate of IPv6 unicast")
    wait_for(network_not_suppressed(tgen), "the network's route")
