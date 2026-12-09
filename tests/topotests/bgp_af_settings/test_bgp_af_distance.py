# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The distances of an IP source prefix (distance (1-255) A.B.C.D/M) belong
to the instance they are configured in.

r1 (AS 65001, the default instance and VRF RED) has the external neighbor
r2 (AS 65002, 10.0.1.2), which announces 10.70.x.0/24. The distance zebra
holds for r2's routes in the default instance tells which entry applies:
20 (external, no entry), 50 (RED's entry for 10.0.1.0/24), 60 (the
default instance's entry).

- An entry in RED leaves the routes of the default instance at 20, also a
  route that arrives after the entry was made.
- An entry of the default instance gives its routes the new distance at
  once (the command tells zebra the routes of its family again), and its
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
from af_settings_lib import config_block, vtysh_json, wait_for

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic BGP files and run-time text; most checks pin running-config blocks"
    ),
]

DEF = "router bgp 65001"
RED = "router bgp 65001 vrf RED"
ENTRY_RED = "distance 50 10.0.1.0/24"
ENTRY_DEF = "distance 60 10.0.1.0/24"


def has_line(block, text):
    """Whether block (lines of the running configuration) has the line text,
    whatever its indentation and trailing blanks (the writer of a distance
    prints a blank for its missing access-list)."""
    return block is not None and any(line.strip() == text for line in block)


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
    tgen.gears["r2"].vtysh_cmd(
        "configure terminal\nrouter bgp 65002\naddress-family ipv4 unicast\n"
        "network %s\n" % prefix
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
    """RED's entry for r2's address is printed in RED only, and a route of
    the default instance that arrives after it keeps the external
    distance."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("configure terminal\n%s\n%s\n" % (RED, ENTRY_RED))

    assert has_line(config_block(r1, RED), ENTRY_RED), "RED does not print its entry"
    assert not has_line(
        config_block(r1, DEF), ENTRY_RED
    ), "the default instance prints RED's entry"

    r2_announces(tgen, "10.70.2.0/24")
    wait_for(zebra_distance_is(tgen, "10.70.2.0/24", 20), "a route after RED's entry")
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 20), "the route before it")


def test_entry_of_the_default_instance_applies_at_once(tgen):
    """The default instance's entry changes the distance of the route in
    zebra without a new announcement, its removal changes it back."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("configure terminal\n%s\n%s\n" % (DEF, ENTRY_DEF))
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 60), "the entry made")

    r1.vtysh_cmd("configure terminal\n%s\nno %s\n" % (DEF, ENTRY_DEF))
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 20), "the entry removed")


def test_view_removed_keeps_the_entries_of_others(tgen):
    """A view made and removed leaves the entries of the default instance
    and of RED: both are printed, and a new route of the default instance
    takes the default instance's distance."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("configure terminal\n%s\n%s\n" % (DEF, ENTRY_DEF))
    wait_for(zebra_distance_is(tgen, "10.70.1.0/24", 60), "the entry made")

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65009 view V\nbgp router-id 10.0.9.9\n"
    )
    assert config_block(r1, "router bgp 65009 view V") is not None, "no view"
    r1.vtysh_cmd("configure terminal\nno router bgp 65009 view V\n")
    assert config_block(r1, "router bgp 65009 view V") is None, "the view stays"

    assert has_line(config_block(r1, DEF), ENTRY_DEF), "the default instance lost it"
    assert has_line(config_block(r1, RED), ENTRY_RED), "RED lost its entry"

    r2_announces(tgen, "10.70.3.0/24")
    wait_for(zebra_distance_is(tgen, "10.70.3.0/24", 60), "a route after the view")


def test_revived_default_instance_has_none(tgen):
    """The default instance holds a vpn route, so its deletion hides it.
    Made again, it prints none of its entries; RED keeps its own."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        "configure terminal\n%s\naddress-family ipv4 vpn\n"
        "network 10.80.1.0/24 rd 1:1 label 100\n" % DEF
    )

    def vpn_route():
        routes = vtysh_json(r1, "show bgp ipv4 vpn rd 1:1 10.80.1.0/24 json")
        return None if routes.get("1:1") else "no vpn route in the default instance"

    wait_for(vpn_route, "the vpn route")

    r1.vtysh_cmd("configure terminal\nno %s\n" % DEF)
    assert config_block(r1, DEF) is None, "the default instance is still printed"

    r1.vtysh_cmd("configure terminal\n%s\nbgp router-id 10.0.1.1\n" % DEF)
    block = config_block(r1, DEF)
    assert block is not None, "the default instance was not made again"
    assert not has_line(block, ENTRY_DEF), "the revived default instance kept its entry"
    assert has_line(config_block(r1, RED), ENTRY_RED), "RED lost its entry"
