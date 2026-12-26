#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The traffic of test_bgp_evpn_silent_host.py to a host that answers all the time,
when no leaf has an Ethernet segment.
"""

import os
import sys

import pytest


CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413,W0401,W0614
from silent_host import *

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = start(request.module.__name__, segment=False)
    yield tgen
    tgen.stop_topology()


@pytest.mark.parametrize("version", [4, 6])
@pytest.mark.parametrize("senders", ["none", "leaf3", "leaf2 leaf3"])
def test_steady_traffic(tgen, senders, version):
    "leaf1 only routes, and these leaves send the prefix route of the subnet"
    no_domain(tgen)
    subnet(tgen, senders.split() if senders != "none" else [])
    what = "no segment, prefix from %s" % senders
    gaps = steady(tgen, what, version)
    assert not gaps, "no answer from, to, how many: %s" % gaps
