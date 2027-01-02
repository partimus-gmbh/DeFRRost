#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The preferred leaf of a port-active segment comes back, by its link or as a new node, with
the bonds of the leaves and of the server at both LACP rates.

The server is without a leaf for a moment only. So it is when LACP is lost on the new link
for its first seconds.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import late_host as host
from lib import topotest
from port_active import lab, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

DARK = 2000


@pytest.fixture(scope="module", params=("fast", "slow"), autouse=True)
def rate(request):
    "How often each end asks the other for LACP."
    name = "%s_%s" % (request.module.__name__, request.param)
    tgen = lab(name, "lacp", rate=request.param)
    yield request.param
    tgen.stop_topology()


@pytest.mark.parametrize("lost", (0, 5))
@pytest.mark.parametrize("how", ("link", "boot"))
def test_the_preferred_leaf_comes_back(rate, how, lost, record_property):
    host.in_order()
    if how == "link":
        host.link_goes()
    else:
        host.node_ends()
    host.lacp_lost(lost > 0)
    try:
        host.gone()
        with host.Watch() as watch:
            if how == "link":
                host.link_comes()
            else:
                host.node_boots(rate)
            topotest.sleep(lost, "LACP is lost")
            host.lacp_lost(False)
            within(90, lambda: host.serves_the_host("leaf1"), "leaf1 serves")
            topotest.sleep(2, "what comes behind it")
    finally:
        host.lacp_lost(False)
    name = "%s, %s, LACP lost for %d s" % (rate, how, lost)
    host.check(watch, record_property, name, DARK)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
