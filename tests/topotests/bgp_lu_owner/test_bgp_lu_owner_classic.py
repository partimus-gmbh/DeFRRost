#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
One owner of labeled unicast, classic mode: r1 runs a classic bgpd, configured through vtysh.
The cases and the topology are lu_owner_lib's; in this order they follow
one learned labeled-unicast prefix (LEARNED, from r2) through a policy
edit, an overlapping local origination, its withdrawal, the family's
deactivation and a cold start, with r1's selected path, its zebra's route
and r3's route observed separately,
and check prefer-global-next-hop and the addpath count on the way.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lu_owner_lib import (
    addpath_count,
    cold_start,
    converged,
    deactivation,
    origination,
    origination_withdrawn,
    policy_edit,
    prefer_global,
    start,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: r1 as a classic bgpd beside the model one"
    ),
]

MODEL = False


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, MODEL)
    yield tgen
    tgen.stop_topology()


def test_converged(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    converged(tgen, MODEL)


def test_a_policy_edit_reaches_the_learned_route(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    policy_edit(tgen, MODEL)


def test_an_overlapping_origination_is_the_one_record(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    origination(tgen, MODEL)


def test_the_learned_route_comes_back_when_the_origination_goes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    origination_withdrawn(tgen, MODEL)


def test_deactivation_clears_what_the_family_taught(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    deactivation(tgen, MODEL)


def test_prefer_global_reaches_labeled_unicast(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    prefer_global(tgen, MODEL)


def test_the_addpath_count_is_read_where_it_is_written(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    addpath_count(tgen, MODEL)


def test_the_same_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    cold_start(tgen, MODEL)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
