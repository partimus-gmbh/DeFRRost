#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
No frr.conf, mgmtd reads its own file mgmtd.conf: its startup
configuration is complete once it has read it. Then mgmtd restarts alone
under zebra and staticd and reads the file again: they run no callback
under the roots they replace on a new connection.
"""

import os
import sys

import pytest
from lib.topogen import Topogen, TopoRouter

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    OWN_FILES,
    debug_off,
    debug_on,
    no_root_callbacks,
    restart_mgmtd,
    route_ok,
    startup_config,
    wait_first_config,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_config(TopoRouter.RD_ZEBRA, "")
    r1.load_config(TopoRouter.RD_STATIC, "")
    r1.load_config(TopoRouter.RD_MGMTD, "mgmtd.conf")
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_own_files(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_first_config(r1, timeout=20)
    assert startup_config(r1) == OWN_FILES
    route_ok(r1)


def test_mgmtd_alone_with_its_files(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    offsets = debug_on(r1)
    try:
        restart_mgmtd(r1)
        wait_first_config(r1, timeout=20)
        assert startup_config(r1) == OWN_FILES
        no_root_callbacks(r1, offsets)
        route_ok(r1)
    finally:
        debug_off(r1)
