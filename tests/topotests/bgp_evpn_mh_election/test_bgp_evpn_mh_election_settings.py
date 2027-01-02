#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The settings of the election: algorithm and evi-range of a segment, evi of a bridge
domain, each unset, set and with the others. See election_lab.py for the topology.
"""

import os
import sys

import pytest
from lib import topotest
from lib.evpn_segment import segment_entry, segment_path
from lib.mgmt_edit import edits_refused

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_cases as cases
import election_lab as lab
from election_drivers import Configured

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request)


@pytest.fixture
def driver(tgen):
    "Both leaves with their preferences and nothing else, no route of the peer."
    lab.start(tgen, limit=30)
    driver = Configured(tgen)
    try:
        yield driver
    finally:
        driver.end()


@pytest.mark.parametrize(
    "one, other", cases.PAIRS, ids=lambda algorithm: algorithm or "unset"
)
def test_algorithms(driver, one, other):
    cases.algorithms(driver, one, other)


@pytest.mark.parametrize("algorithm", cases.DIVIDED)
def test_each_vlan_has_one_forwarder(driver, algorithm):
    cases.one_of_each(driver, algorithm)


@pytest.mark.parametrize("algorithm", cases.DIVIDED)
def test_preference_has_no_effect(driver, algorithm):
    cases.preference_has_no_effect(driver, algorithm)


@pytest.mark.parametrize(
    "algorithm, community",
    (
        (None, "06060240000000c8"),
        ("preference", "06060240000000c8"),
        ("lowest-preference", "06060340000000c8"),
        ("modulo", "0606004000000000"),
        ("hrw", "0606014000000000"),
    ),
    ids=lambda value: value or "unset",
)
def test_the_octets_of_our_route(driver, algorithm, community):
    "The algorithm, and the preference 200 only where it is one of the algorithm."
    driver.elect("leaf1", algorithm=algorithm)
    topotest.expect_within(
        lambda: [octets.hex() for octets in lab.sent(driver.tgen, "leaf1")],
        [community],
        lab.SOON,
        "the community of leaf1",
    )


def test_a_range_is_not_said(driver):
    "With a range the route says the highest preference, as without."
    driver.lowest((101, 105))
    driver.elected("the range")
    assert lab.sent(driver.tgen, "leaf1") == lab.own_say("leaf1")


@pytest.mark.parametrize(
    "those", (((101, 105),), ((103, 103), (111, 120))), ids=("one", "two")
)
def test_ranges(driver, those):
    cases.ranges(driver, *those)


def test_ranges_and_fallback(driver):
    cases.ranges_and_fallback(driver)


@pytest.mark.parametrize("algorithm", cases.DIVIDED)
def test_evi(driver, algorithm):
    cases.evi(driver, algorithm)


def test_evi_and_ranges(driver):
    cases.evi_and_ranges(driver)


def test_with_an_sros(driver):
    cases.with_an_sros(driver)


def test_a_peer_with_hrw(driver):
    cases.a_peer_with_hrw(driver)


@pytest.mark.parametrize(
    "election, message",
    (
        (
            {"algorithm": "modulo", "evi-range": [(1, 5)]},
            "ranges belong to algorithm preference",
        ),
        (
            {"algorithm": "hrw", "evi-range": [(1, 5)]},
            "ranges belong to algorithm preference",
        ),
        (
            {"algorithm": "lowest-preference", "evi-range": [(1, 5)]},
            "ranges belong to algorithm preference",
        ),
        ({"evi-range": [(1, 5), (5, 9)]}, "two ranges overlap"),
        ({"evi-range": [(1, 9), (3, 5)]}, "two ranges overlap"),
        (
            {"algorithm": "modulo", "non-revertive": True},
            "non-revertive needs an algorithm with a preference",
        ),
        (
            {"algorithm": "hrw", "non-revertive": True},
            "non-revertive needs an algorithm with a preference",
        ),
    ),
    ids=("modulo", "hrw", "lowest", "touching", "inside", "stay-modulo", "stay-hrw"),
)
def test_refused(tgen, election, message):
    "The commit is refused with the reason, and the entry is as it was."
    entry = segment_entry(lab.ONE.port, lab.ONE.esi, preference=200)
    settings = dict(election)
    if "evi-range" in settings:
        settings["evi-range"] = [
            {"start": a, "end": b} for a, b in settings["evi-range"]
        ]
    entry["frr-services:ethernet-segment"][0]["df-election"].update(settings)
    path = segment_path(lab.ONE.port)
    edits_refused(tgen.gears["leaf1"], [("replace", path, entry)], message, [path])


RANGES = {"evi-range": [{"start": 1, "end": 5}]}
STAYS = {"non-revertive": True}


@pytest.mark.parametrize(
    "before, then",
    ((RANGES, STAYS), (STAYS, RANGES), ({}, dict(RANGES, **STAYS))),
    ids=("ranges-first", "stay-first", "at-once"),
)
def test_non_revertive_beside_ranges(tgen, before, then):
    "One segment has one of the two, whichever comes first."
    leaf = tgen.gears["leaf1"]
    path = segment_path(lab.ONE.port)
    lab.edit_segment(leaf, lab.ONE, **before)
    try:
        edits_refused(
            leaf,
            [("merge", path + "/df-election", {"frr-services:df-election": then})],
            "non-revertive does not work beside evi-range yet",
            [path],
        )
    finally:
        lab.edit_segment(leaf, lab.ONE)
