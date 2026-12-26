#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A host moves between a leaf that has it on an Ethernet segment and one that has
it on a plain port, and keeps its MAC and its addresses.

A leaf with a segment announces a host only while it answers. The cases are
those of test_bgp_evpn_host_move.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from host_move_common import (
    HOST,
    expect_behind,
    host_goes_to,
    host_lives_at,
    move,
    on_segment,
    speak,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, bonds=("pe2",))
    on_segment("pe2")


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(name="family", params=list(HOST))
def fixture_family(request):
    "The host is behind pe1, and both leaves know."
    host_lives_at("pe1")
    return request.param


def test_host_moves_back(family):
    host_goes_to("pe2", family)
    host_goes_to("pe1", family)


def test_ten_moves(family):
    for _ in range(5):
        host_goes_to("pe2", family)
        host_goes_to("pe1", family)


def test_host_does_not_ask(family):
    move("pe2")
    speak(family, "rarp")
    expect_behind("pe2", family)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
