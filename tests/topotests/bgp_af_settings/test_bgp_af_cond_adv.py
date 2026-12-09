# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The count of advertise-maps of an instance, which keeps the scanner of the
conditional advertisement running, is what is configured: it does not
drift when a member's own advertise-map goes, a neighbor with one is
deleted, or a member joins a group that has one. A member whose own
advertise-map goes takes its group's whole condition.

r1 (AS 65001) has the peer-group PG with the member r2 (10.0.1.2, AS
65002). r1 originates 10.70.1.0/24 (the advertise-map AM matches it) and
10.70.9.0/24 (the condition map CM matches it, CM-ABSENT matches
10.70.99.0/24, which nobody has). The scanner runs every 5 seconds while it
runs: r1's neighbor state shows when it runs next, and shows nothing while
it is off.

- r2's own advertise-map set and removed twice, PG without one: the scanner
  is off after each removal.
- PG with exist-map CM, r2 with its own exist-map CM-ABSENT (r2 loses
  10.70.1.0/24); r2's own removed: r2 holds PG's condition and gets
  10.70.1.0/24 again.
- A neighbor with an advertise-map deleted: the scanner is off.
- A member joins PG while PG has an advertise-map, PG's is removed, then
  r2's own advertise-map set and removed: the scanner is off.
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

R2 = "10.0.1.2"
OTHER = "10.0.1.9"
ADVERTISED = "10.70.1.0/24"
SCANNER = "bgpTimerUntilConditionalAdvertisementsSec"
# printed for every neighbor: its absence means no neighbor state was read
SCANNER_PERIOD = "bgpTimerConfiguredConditionalAdvertisementsSec"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of cond_adv/."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "cond_adv", name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def peer_key(peer):
    "The list and key of peer, a neighbor address or a group name."
    if peer[0].isdigit():
        return "neighbor", {"address": peer}, "neighbor[address='%s']" % peer
    return "group", {"name": peer}, "group[name='%s']" % peer


def advertise_map(tgen, peer, condition_map):
    """peer's advertise-map AM with the exist-map condition_map in IPv4
    unicast of r1 (None: removed)."""
    kind, key, step = peer_key(peer)
    if condition_map is None:
        edit_ok(
            tgen.gears["r1"],
            "remove",
            bgp_xpath()
            + "/%s/address-family/ipv4-unicast/conditional-advertisement" % step,
        )
        return
    entry = dict(key)
    entry["address-family"] = {
        "ipv4-unicast": {
            "conditional-advertisement": {
                "advertise-route-map": "AM",
                "condition": "exist",
                "condition-route-map": condition_map,
            }
        }
    }
    bgp_merge(tgen.gears["r1"], {kind: [entry]})


def neighbor(tgen, address, **settings):
    "r1's neighbor address with settings (none: removed)."
    if not settings:
        edit_ok(
            tgen.gears["r1"],
            "remove",
            bgp_xpath() + "/neighbor[address='%s']" % address,
        )
        return
    entry = {"address": address}
    entry.update(settings)
    bgp_merge(tgen.gears["r1"], {"neighbor": [entry]})


def r2_neighbor(tgen):
    "r1's state of r2 ({} when it has none)."
    answer = vtysh_json(tgen.gears["r1"], "show bgp neighbors %s json" % R2)
    return answer.get(R2, {})


def scanner_runs(tgen, want):
    "A check: r1's scanner runs (want True) or is off (want False)."

    def check():
        neighbor = r2_neighbor(tgen)
        if SCANNER_PERIOD not in neighbor:
            return "no state of r2 at r1"
        runs = SCANNER in neighbor
        if runs != want:
            return "the scanner %s" % ("is off" if want else "still runs")
        return None

    return check


def r2_has_advertised(tgen, want):
    "A check: r2 has 10.70.1.0/24 (want True) or not."

    def check():
        route = vtysh_json(
            tgen.gears["r2"], "show bgp ipv4 unicast %s json" % ADVERTISED
        )
        has = bool(route.get("paths"))
        if has != want:
            return "r2 %s %s" % ("lacks" if want else "has", ADVERTISED)
        return None

    return check


def r2_condition(tgen):
    "What r1 holds of r2's advertise-map in IPv4 unicast (None: none)."
    family = r2_neighbor(tgen).get("addressFamilyInfo", {}).get("ipv4Unicast", {})
    advmap = family.get("advertiseMap")
    if advmap is None:
        return None
    return (
        advmap.get("advertiseMap"),
        advmap.get("conditionMap"),
        advmap.get("condition"),
    )


def test_converged(tgen):
    "r2 has 10.70.1.0/24 from r1, and the scanner is off."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(r2_has_advertised(tgen, True), "r1's route at r2")
    wait_for(scanner_runs(tgen, False), "no scanner without an advertise-map")


def test_member_set_and_removed_twice(tgen):
    """r2's own advertise-map set and removed, twice, while PG has none:
    the scanner is off after each removal and r2 holds no condition."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for _ in range(2):
        advertise_map(tgen, R2, "CM")
        wait_for(scanner_runs(tgen, True), "the scanner with r2's advertise-map")
        advertise_map(tgen, R2, None)
        wait_for(scanner_runs(tgen, False), "the scanner after r2's removal")
        assert r2_condition(tgen) is None, "r2 keeps %s" % (r2_condition(tgen),)


def test_member_takes_group_condition(tgen):
    """PG advertises 10.70.1.0/24 while 10.70.9.0/24 exists, r2's own
    advertise-map waits for 10.70.99.0/24 and withdraws it. r2's own
    removed: PG's condition holds and r2 gets the route again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    advertise_map(tgen, "PG", "CM")
    wait_for(r2_has_advertised(tgen, True), "the route at r2 with PG's condition")

    advertise_map(tgen, R2, "CM-ABSENT")
    wait_for(
        r2_has_advertised(tgen, False), "the route withdrawn by r2's own condition"
    )

    advertise_map(tgen, R2, None)
    assert r2_condition(tgen) == ("AM", "CM", "EXIST"), "r2 holds %s" % (
        r2_condition(tgen),
    )
    wait_for(r2_has_advertised(tgen, True), "the route at r2 with PG's condition again")

    advertise_map(tgen, "PG", None)
    wait_for(scanner_runs(tgen, False), "the scanner after PG's removal")
    wait_for(r2_has_advertised(tgen, True), "the route at r2 without a condition")


def test_deleted_neighbor(tgen):
    "A neighbor with an advertise-map deleted: the scanner is off."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    neighbor(tgen, OTHER, **{"remote-as": 65009})
    advertise_map(tgen, OTHER, "CM")
    wait_for(scanner_runs(tgen, True), "the scanner with the neighbor's advertise-map")

    neighbor(tgen, OTHER)
    wait_for(scanner_runs(tgen, False), "the scanner after the neighbor went")


def test_member_joins_group_with_one(tgen):
    """A member joins PG while PG has an advertise-map, PG's is removed,
    then r2's own is set and removed: the scanner is off."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    advertise_map(tgen, "PG", "CM")
    neighbor(tgen, OTHER, group="PG")
    wait_for(scanner_runs(tgen, True), "the scanner with PG's advertise-map")

    advertise_map(tgen, "PG", None)
    wait_for(scanner_runs(tgen, False), "the scanner after PG's removal")

    advertise_map(tgen, R2, "CM")
    wait_for(scanner_runs(tgen, True), "the scanner with r2's advertise-map")
    advertise_map(tgen, R2, None)
    wait_for(scanner_runs(tgen, False), "the scanner after r2's removal")

    neighbor(tgen, OTHER)
