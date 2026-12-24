#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What zebra keeps of a bgpd that ended at a contradicting VRF add. Without
graceful restart its routes go with its session. With it they stay, as after a
crash of bgpd: also a route of RED in the table of the VRF that has RED's
number now. The stale time ends that, with a new bgpd or without one.
contradiction_common.py describes the routers.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from contradiction_common import (
    BGP_BLUE,
    BGP_RED,
    STATIC_BLUE,
    STATIC_RED,
    build,
    check_routes,
    expect,
    fresh,
    start_again,
    vrf_device,
    zebra_away,
    zebra_back,
)
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.vrf_contradiction import each_ends_once, log_sizes, pids, vrf_rename

pytestmark = [pytest.mark.mgmtd, pytest.mark.bgpd]

DAEMONS = ["bgpd", "staticd"]
START = {10: {BGP_RED, STATIC_RED}, 20: {BGP_BLUE, STATIC_BLUE}}
GR = "/frr-bgp:bgp/graceful-restart"


@pytest.fixture(scope="module")
def tgen(request):
    "The topology, r1 with bgpd and staticd."
    tgen = build(request.module.__name__, DAEMONS)
    expect(check_routes, tgen.gears["r1"], START)
    yield tgen
    tgen.stop_topology()


def restart_with(r1, setting):
    """r1 as it started, both tenants with the graceful-restart setting, None
    for unset."""
    edits = []
    for vrf in ("RED", "BLUE"):
        edits.append(("remove", vrf_xpath(vrf, GR), None))
        if setting is not None:
            content = {"name": vrf, "frr-bgp:bgp": {"graceful-restart": setting}}
            edits.append(("merge", vrf_xpath(vrf), {"frr-vrf:vrf": [content]}))
    edits_ok(r1, edits)
    fresh(r1, DAEMONS, START)


def red_is_another_vrf(r1):
    "RED's device is PINK now, and a new RED without ports has another table."
    vrf_rename(r1, "RED", "PINK")
    vrf_device(r1, "RED", 11)


AFTER = {11: {STATIC_RED}, 20: {BGP_BLUE, STATIC_BLUE}}


@pytest.mark.parametrize("setting", [{"mode": "disable"}, None], ids=["off", "unset"])
def test_without_graceful_restart(tgen, setting):
    "No route of the ended bgpd is left before a new one is started."
    r1 = tgen.gears["r1"]
    restart_with(r1, setting)
    sizes = log_sizes(r1, DAEMONS)
    red_is_another_vrf(r1)
    each_ends_once(r1, DAEMONS, sizes, "RED")
    expect(check_routes, r1, {})
    start_again(r1, DAEMONS, AFTER)


def test_new_bgpd_takes_over_what_is_its_own(tgen):
    """The new bgpd has BLUE as before. RED's route in PINK's table is of a VRF
    the new bgpd has no instance for: it is not the new bgpd's to end, and
    stays until the stale time is over."""
    r1 = tgen.gears["r1"]
    restart_with(r1, {"mode": "restarter", "rib-stale-time": 60})
    sizes = log_sizes(r1, DAEMONS)
    red_is_another_vrf(r1)
    each_ends_once(r1, DAEMONS, sizes, "RED")
    expect(check_routes, r1, {10: {BGP_RED}, 20: {BGP_BLUE}}, count=10)
    r1.startDaemons(DAEMONS)
    expect(check_routes, r1, {10: {BGP_RED}, **AFTER}, count=40)
    before = pids(r1)
    expect(check_routes, r1, AFTER, count=90)
    assert pids(r1) == before


def test_routes_stay_until_the_stale_time_ends(tgen):
    "The routes stay, and go without a new bgpd when the stale time is over."
    r1 = tgen.gears["r1"]
    restart_with(r1, {"mode": "restarter", "rib-stale-time": 15})
    sizes = log_sizes(r1, DAEMONS)
    red_is_another_vrf(r1)
    each_ends_once(r1, DAEMONS, sizes, "RED")
    expect(check_routes, r1, {10: {BGP_RED}, 20: {BGP_BLUE}}, count=10)
    expect(check_routes, r1, {})
    start_again(r1, DAEMONS, AFTER)


def test_graceful_restart_and_zebra_away(tgen):
    """The new zebra has RED under another name. bgpd connects, says that it does
    graceful restart in RED and BLUE and sends their routes, before it reads
    the name and ends. So this end is one like the others: RED's route can
    stand in PINK's table, and goes when the stale time is over."""
    r1 = tgen.gears["r1"]
    restart_with(r1, {"mode": "restarter", "rib-stale-time": 15})
    sizes = log_sizes(r1, DAEMONS)
    zebra_away(r1)
    vrf_rename(r1, "RED", "PINK")
    zebra_back(r1)
    each_ends_once(r1, DAEMONS, sizes, "PINK")
    start_again(r1, DAEMONS, {20: {BGP_BLUE, STATIC_BLUE}})


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
