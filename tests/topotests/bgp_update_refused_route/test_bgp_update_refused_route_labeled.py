#!/usr/bin/env python
# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two IPv4 labeled unicast routes with AIGP come in one UPDATE, and r1 keeps
the routes before its policy: both have the AIGP metric in the table, which
the best path and the neighbors take it from.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from refused_route import Speaker, start, vtysh_json, wait_for

pytestmark = [pytest.mark.bgpd]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and its neighbors."
    tgen = start(request.module.__name__)
    yield tgen
    tgen.stop_topology()


def test_labeled_routes_have_aigp(tgen):
    "Both labeled routes of the UPDATE have its AIGP metric."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    speaker = Speaker(tgen, "labeled")

    def metric(prefix):
        table = vtysh_json(r1, "show bgp ipv4 labeled-unicast %s json" % prefix)
        return [path.get("aigpMetric") for path in table.get("paths", [])]

    def received():
        return None if metric("10.1.2.0/24") else "r1 has not 10.1.2.0/24"

    try:
        wait_for(received, "the labeled routes")
        metrics = {prefix: metric(prefix) for prefix in ("10.1.1.0/24", "10.1.2.0/24")}
    finally:
        speaker.stop()
    assert metrics == {
        "10.1.1.0/24": [50],
        "10.1.2.0/24": [50],
    }, "the AIGP metrics of the labeled routes"
