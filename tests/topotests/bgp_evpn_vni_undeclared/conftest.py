#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The topology of the suite and r1 as each case finds and leaves it.

    r1-eth0 ---- r2-eth0

r1 and r2 declare the bridge domain bd100 (VNI 100) and the tenant red
(L3VNI 3001). r1's kernel has
- vxlan100 with the VNI 100,
- vxlan200 with the VNI 200, which nobody declares,
- vxlan0, a single VXLAN device with 3001, and with 301, 302 and 303, which
  nobody declares.
The tests make further devices.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen
from vni_undeclared_common import (
    bridge_domains,
    changed,
    edit,
    expect,
    links,
    no_bridge_domain,
    start_devices,
    vnis,
)


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    start_devices(tgen.gears["r1"])
    for router in tgen.routers().values():
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % router.name))
    tgen.start_router()
    changed()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def fixture_skip(tgen):
    """Only a daemon that is gone stops the next case. A failed one leaves an
    error in tgen, but each case makes the state it needs."""
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    """r1, once zebra serves the declared VNIs. The devices and the bridge
    domains a case made are gone behind it."""
    router = tgen.gears["r1"]
    expect(lambda: vnis(router), {"100", "3001"}, "the VNIs zebra serves")
    before = links(router)
    names = bridge_domains(router)
    yield router
    for link in sorted(links(router) - before):
        router.cmd_raises("ip link del dev %s" % link)
    gone = [no_bridge_domain(name) for name in bridge_domains(router) - names]
    if gone:
        edit(router, gone)
    changed()
