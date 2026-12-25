#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The cases of election_cases.py against filters set by hand: what they ask of the
ports can be seen there, and a VLAN at the wrong port fails.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_cases as cases
import election_lab as lab
from election_drivers import ByHand

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request)


@pytest.fixture
def driver(tgen):
    "Both leaves with their preferences and nothing else, no route of the peer."
    lab.start(tgen, limit=30)
    driver = ByHand(tgen)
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


def test_a_vlan_at_the_wrong_port(driver):
    "Two VLANs change their ports: each is named, and the count of frames finds none."
    driver.elect("leaf1", algorithm="modulo")
    driver.elect("leaf2", algorithm="modulo")
    want = driver.want()
    driver.number("leaf1", {101: 102, 102: 101})
    result = lab.differs(driver.tgen, want)
    assert result and "leaf1" in result, result
    counts = lab.copies(driver.tgen)["h1"]
    assert [vlan for vlan, count in counts.items() if count != 1] == [101, 102], counts
    assert sorted((counts[101], counts[102])) == [0, 2]
