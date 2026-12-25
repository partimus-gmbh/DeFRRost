#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The BFD profile a neighbor or a group names is an existing profile of
frr-bfd. A name without such a profile is refused, and a profile a
neighbor or a group names cannot be deleted. mgmtd holds the rule, so it
holds with bgpd running and with bgpd stopped, and bgpd takes a neighbor
that names an existing profile, also when it comes back to a tree it
missed.
"""

import json
import os
import sys

import pytest
from lib import bfd_config
from lib.mgmt_edit import config_loads_ok, edit_refused
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R2,
    adapters,
    backend,
    commit,
    loads_ok,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.bfdd]

KEPT = bfd_config.profile("kept")
LATE = bfd_config.profile("late")
MISSING = 'Invalid leafref value "missing"'


@pytest.fixture(scope="module")
def tgen(request):
    "r1 (bgpd --model, bfdd) alone."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model"), "bfdd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def state_line(r1, line):
    "A check: r1's bgpd runs with line (show bgp state-text)."

    def check():
        out = r1.vtysh_cmd("show bgp state-text")
        return None if line in out else "bgpd runs without %r:\n%s" % (line, out)

    return check


def neighbor_profile(name):
    return {MODULE: {"neighbor": [{"address": R2, "bfd": {"profile": name}}]}}


def group_profile(name):
    return {MODULE: {"group": [{"name": "G", "bfd": {"profile": name}}]}}


def test_a_named_profile_is_taken(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1 = tgen.gears["r1"]
    bfd_config.commit(r1, [KEPT + " detect-multiplier 4"])
    tree = dict(INSTANCE)
    tree["group"] = [{"name": "G", "bfd": {"enabled": True, "profile": "kept"}}]
    tree["neighbor"] = [
        {"address": R2, "remote-as": 65002, "bfd": {"enabled": True, "profile": "kept"}}
    ]
    commit(r1, tree)
    wait_for(
        state_line(r1, " neighbor %s bfd profile kept" % R2),
        "bgpd does not run the profile the neighbor names",
    )


@pytest.mark.parametrize("data", [neighbor_profile, group_profile])
def test_a_missing_profile_is_refused(tgen, data):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    edit_refused(tgen.gears["r1"], "merge", BGP, data("missing"), MISSING, BGP)


def test_a_named_profile_is_not_deleted(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bfd_config.commit_refused(
        tgen.gears["r1"], ["delete " + KEPT], 'Invalid leafref value "kept"'
    )


def test_with_bgpd_stopped(tgen):
    "mgmtd refuses alone, and takes a profile made and named in one commit."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    edit_refused(r1, "merge", BGP, neighbor_profile("missing"), MISSING, BGP)
    bfd_config.commit_refused(r1, ["delete " + KEPT], 'Invalid leafref value "kept"')
    bfd_config.commit(
        r1,
        [
            LATE + " detect-multiplier 5",
            "edit merge %s %s"
            % (BGP, json.dumps(neighbor_profile("late"), separators=(",", ":"))),
        ],
    )


def test_bgpd_starts_with_the_profile_it_missed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    assert "bgpd" in adapters(r1)
    wait_for(
        state_line(r1, " neighbor %s bfd profile late" % R2),
        "bgpd does not run the profile named while it was stopped",
    )
