#!/usr/bin/env python
# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An UPDATE of three IPv4 VPN routes comes when the limit of one route is
reached: r1 refuses the first and ends the session. The refused route was
the only one with the attributes of its UPDATE. A bgpd that lets the second
route take them reads freed memory, which AddressSanitizer ends.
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


def test_vpn_route_refused(tgen):
    "The first VPN route of an UPDATE refused: r1 ends the session and runs on."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    refused_and_alive(tgen, "vpn")
