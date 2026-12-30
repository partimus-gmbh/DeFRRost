#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The name of a community alias of the model never reads as a community.

r1 runs bgpd in model mode (bgpd --model). An alias of a community or of
a large community whose name is the text a community (1:12), a large
community (65001:1:1) or a well-known community (no-export) spells itself
with is refused at the commit. A name no community spells is taken. What
bgpd holds is read from "show bgp state-text".
"""

import os
import sys

import pytest
from lib.mgmt_edit import edit_ok, edit_refused
from lib.policy_statements import (
    ROOT,
    at,
    communities,
    large_communities,
    listed,
    policy,
)
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from model_lists import aliases, is_held, wait_backend

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


SMALL, LARGE = "community-alias", "large-community-alias"
VALUES = {SMALL: communities("65000:9"), LARGE: large_communities("65000:1:1")}


def alias(kind, name):
    return listed(kind, name, value=VALUES[kind])


def test_bgpd_is_a_backend(r1):
    assert wait_backend(r1) is None


@pytest.mark.parametrize(
    "kind,name",
    [
        (SMALL, "1:12"),
        (SMALL, "65001:1:1"),
        (SMALL, "no-export"),
        (SMALL, "blackhole"),
        (LARGE, "1:12"),
        (LARGE, "accept-own"),
    ],
)
def test_a_name_that_reads_as_a_community_is_refused(r1, kind, name):
    edit_refused(
        r1,
        "merge",
        ROOT,
        policy(alias(kind, name)),
        "The alias %s reads as a community" % name,
        ROOT,
        unchanged=is_held(r1, {}),
    )


def test_a_name_that_does_not_read_as_a_community_is_taken(r1):
    edit_ok(r1, "merge", ROOT, policy(alias(SMALL, "A1:12"), alias(LARGE, "12")))
    assert aliases(r1) == {"65000:9": "A1:12", "65000:1:1": "12"}
    edit_ok(r1, "delete", at(SMALL, "A1:12"))
    edit_ok(r1, "delete", at(LARGE, "12"))
    assert aliases(r1) == {}


@pytest.mark.parametrize("name", ["1:2:3:4", "65535:65281", "01:12", "65536:1"])
def test_a_name_that_no_community_spells_is_taken(r1, name):
    """No community spells itself so: 1:2:3:4 has four numbers, 65535:65281
    is no-export, 01:12 has a leading zero, 65536 is out of range."""
    edit_ok(r1, "merge", ROOT, policy(alias(SMALL, name)))
    assert aliases(r1) == {"65000:9": name}
    edit_ok(r1, "delete", at(SMALL, name))
    assert aliases(r1) == {}
