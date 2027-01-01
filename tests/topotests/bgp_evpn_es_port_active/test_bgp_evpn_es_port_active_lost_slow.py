#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#

"""
The leaf that serves a port-active segment loses LACP with the server at the slow rate: each
side asks for a frame each 30 s, and the kernel knows behind 90 s that none comes.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import late_host as host
import lost_host as lost
from port_active import lab

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

RATE = "slow"


@pytest.fixture(scope="module", autouse=True)
def tgen(request):
    made = lab(request.module.__name__, "lacp", rate=RATE)
    yield made
    made.stop_topology()


@pytest.fixture(autouse=True)
def back():
    "leaf1 serves in front of the case, and the server speaks LACP behind it."
    host.in_order()
    yield
    host.as_ever()


@pytest.mark.parametrize("way", lost.WAYS)
def test_the_role_goes_to_a_leaf_that_hears_the_server(way, record_property):
    lost.the_role_moves(way, RATE, record_property)


def test_nobody_hears_the_server(record_property):
    lost.nobody_hears(RATE, record_property)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
