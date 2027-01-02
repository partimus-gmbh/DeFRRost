# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The distances of an IP source prefix (distance-by-source) belong to the
instance they are configured in.

r1 (AS 65001, the default instance and VRF RED) has the external neighbor
r2 (AS 65002, 10.0.1.2), which announces 10.70.x.0/24. The distance zebra
holds for r2's routes in the default instance tells which entry applies:
20 (external, no entry), 50 (RED's entry for 10.0.1.0/24), 60 (the
default instance's entry).

- An entry in RED leaves the routes of the default instance at 20, also a
  route that arrives after the entry was made.
- An entry of the default instance gives its routes the new distance at
  once (the change tells zebra the routes of its family again), and its
  removal gives the old one back.
- A view made and removed leaves the entries of the default instance and
  of RED.
- A default instance that is deleted while it stays hidden (it holds a vpn
  route) and is made again starts with none of its entries; RED keeps
  its own.
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_settings_lib import bgp_merge, bgp_xpath, running_bgp, vtysh_json, wait_for
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

SOURCE = "10.0.1.0/24"
DEF_INSTANCE = {
    "autonomous-system": 65001,
    "router-id": "10.0.1.1",
    "ebgp-requires-policy": False,
    "neighbor": [
        {
            "address": "10.0.1.2",
            "remote-as": 65002,
            "timers": {"keepalive": 3, "holdtime": 10, "connect-retry": 1},
        }
    ],
}


def entry_xpath(l3vpn):
    "The xpath of l3vpn's distance of SOURCE in IPv4 unicast."
    return (
        bgp_xpath(l3vpn)
        + "/address-family/ipv4-unicast/distance-by-source[prefix='%s']" % SOURCE
    )


def set_entry(router, l3vpn, distance):
    "l3vpn's distance of SOURCE in IPv4 unicast (None: removed)."
    if distance is None:
        edit_ok(router, "remove", entry_xpath(l3vpn))
        return
    entry = {"prefix": SOURCE, "distance": distance}
    bgp_merge(
        router,
        {"address-family": {"ipv4-unicast": {"distance-by-source": [entry]}}},
        l3vpn,
    )


def entries(router, l3vpn):
    "The distances by source of l3vpn's IPv4 unicast in router's running data."
    family = running_bgp(router, l3vpn).get("address-family", {})
    return {
        entry["prefix"]: entry["distance"]
        for entry in family.get("ipv4-unicast", {}).get("distance-by-source", [])
    }


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of distance/."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "distance", name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def r2_announces(tgen, prefix):
    "r2 announces prefix."
    bgp_merge(
        tgen.gears["r2"],
        {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}},
    )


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


def test_converged(tgen):
    "r2's route is in r1's zebra with the external distance."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 20), "r2's first route")


def test_entry_of_red_leaves_the_default_instance(tgen):
    """RED's entry for r2's address leaves the default instance: a route of
    the default instance that arrives after it keeps the external
    distance."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    set_entry(tgen.gears["r1"], "RED", 50)
    r2_announces(tgen, "10.70.2.0/24")
    wait_for(zebra_distance_is(tgen, "10.70.2.0/24", 20), "a route after RED's entry")
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 20), "the route before it")


def test_entry_of_the_default_instance_applies_at_once(tgen):
    """The default instance's entry changes the distance of the route in
    zebra without a new announcement, its removal changes it back."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    set_entry(r1, "default", 60)
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 60), "the entry made")
    set_entry(r1, "default", None)
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 20), "the entry removed")


def test_view_removed_keeps_the_entries_of_others(tgen):
    """A view made and removed leaves the entries of the default instance
    and of RED: a new route of the default instance takes the default
    instance's distance."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    set_entry(r1, "default", 60)
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 60), "the entry made")
    edit_ok(
        r1,
        "merge",
        "/frr-bgp:bgp",
        {
            "frr-bgp:bgp": {
                "view": [
                    {
                        "name": "V",
                        "autonomous-system": 65009,
                        "router-id": "10.0.9.9",
                    }
                ]
            }
        },
    )

    def view_runs():
        views = vtysh_json(r1, "show bgp view V json")
        return None if views.get("routerId") else "no view V: %s" % views

    wait_for(view_runs, "the view")
    edit_ok(r1, "remove", "/frr-bgp:bgp/view[name='V']")
    assert entries(r1, "RED") == {SOURCE: 50}, "RED: %s" % entries(r1, "RED")
    r2_announces(tgen, "10.70.3.0/24")
    wait_for(zebra_distance_is(tgen, "10.70.3.0/24", 60), "a route after the view")
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 60), "the route before it")


def test_revived_default_instance_has_none(tgen):
    """The default instance holds a vpn route, so its deletion hides it.
    Made again without its entry, r2's routes are at the external
    distance; RED keeps its own entry."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    network = {
        "administrator": 1,
        "assigned-number": 1,
        "prefix": "10.80.1.0/24",
        "label": 100,
    }
    bgp_merge(r1, {"address-family": {"ipv4-vpn": {"network": {"rd-as2": [network]}}}})

    def vpn_route():
        routes = vtysh_json(r1, "show bgp ipv4 vpn rd 1:1 10.80.1.0/24 json")
        return None if routes.get("1:1") else "no vpn route in the default instance"

    wait_for(vpn_route, "the vpn route")
    edit_ok(r1, "remove", bgp_xpath())
    bgp_merge(r1, DEF_INSTANCE)
    wait_for(
        zebra_distance_is(tgen, "10.70.1.0/24", 20),
        "r2's route in the revived default instance",
    )
    assert entries(r1, "RED") == {SOURCE: 50}, "RED: %s" % entries(r1, "RED")
