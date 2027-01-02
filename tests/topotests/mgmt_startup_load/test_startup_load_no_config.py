#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
No configuration at all, neither frr.conf nor a file mgmtd reads itself:
mgmtd's startup configuration is complete once it looked for its files,
zebra and staticd get their (empty) first configuration right away.
"""

import os
import sys

import pytest
from lib.topogen import Topogen, TopoRouter

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import OWN_FILES, startup_config, wait_first_config

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

# the files whose configuration mgmtd takes
MGMTD_READS = [
    "frr.conf",
    "mgmtd.conf",
    "zebra.conf",
    "staticd.conf",
    "ripd.conf",
    "ripngd.conf",
]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    # "": no file at all, not even an empty one
    r1.load_config(TopoRouter.RD_ZEBRA, "")
    r1.load_config(TopoRouter.RD_STATIC, "")
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_no_configuration(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    files = r1.cmd_raises("ls /etc/frr").split()
    read = [f for f in files if f in MGMTD_READS]
    assert not read, "configuration files for mgmtd: %s" % read
    wait_first_config(r1, timeout=20)
    assert startup_config(r1) == OWN_FILES
