# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A delete of the standard style removes an entry of an expanded list: the
value of the command is no community, the unsetter falls back to a lookup
of the expanded style (bgpd/bgp_clist.c, community_list_unset() and
extcommunity_list_unset()). The behaviour predates the fork's changes and
stays (maintainer's decision, 2026-12-04). This table pins it, for
community and extended community lists, as the recorded table of the
same name under vty_rows/ says (see test_bgp_core_api_policy.py).
"""

import os

import pytest
from lib import vty_recorder
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic policy commands"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))

CFG = []

STANDARD_DELETE_OF_EXPANDED = [
    (CFG, "bgp community-list expanded C permit foo"),
    (CFG, "no bgp community-list standard C permit foo"),
    (CFG, "bgp extcommunity-list expanded E permit foo"),
    (CFG, "no bgp extcommunity-list standard E permit foo"),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_a_standard_delete_removes_an_expanded_entry(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bad = vty_recorder.check_table(
        tgen.gears["r1"],
        STANDARD_DELETE_OF_EXPANDED,
        os.path.join(CWD, "vty_rows", "standard_delete_of_expanded.json"),
        tgen.logdir,
        vty_recorder.recording(),
    )
    assert not bad, "\n".join(bad)
