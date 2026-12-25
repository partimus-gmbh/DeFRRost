#!/usr/bin/env python
# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
One UPDATE with an IPv4 unicast route in its NLRI field and flowspec rules
in MP_REACH_NLRI, which share the attributes. The limit of IPv4 unicast is
reached: r1 refuses the route, which was the only one with the attributes,
and ends the session. A bgpd that lets the flowspec rules take them reads
freed memory, which AddressSanitizer ends.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from refused_route import refused_and_alive, start

pytestmark = [pytest.mark.bgpd]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and its neighbors."
    tgen = start(request.module.__name__)
    yield tgen
    tgen.stop_topology()


def test_ipv4_route_refused(tgen):
    "The IPv4 route refused beside flowspec rules: r1 runs on."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    refused_and_alive(tgen, "mixed")
