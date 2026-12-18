#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A load of frr.conf that fails ends mgmtd's startup configuration as a
load that succeeds: zebra and staticd get their first configuration when
it ends, not at the bound.

- The vtysh of the load goes away inside the configuration mode of the
  load (`configure terminal file-lock`), before the end of the file.
- mgmtd restarts alone and `vtysh -b` loads a file whose YANG section
  mgmtd refuses: the text part is applied. zebra and staticd hold nothing
  of mgmtd's (the load before applied nothing), so running, which is not
  whole, is their first configuration.
"""

import os
import sys

import pytest
from lib.mgmt_edit import backend_init_held
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    FRR_CONF,
    LOADED,
    NOT_WHOLE,
    adapter_lines,
    held_ok,
    restart_mgmtd,
    route_ok,
    running_config,
    startup_config,
    wait_first_config,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

REFUSED = """ip route 10.1.9.0/24 Null0
!
yang-config json
{
  "frr-defaults:defaults": {
    "profile": "frr-defaults:no-such-profile"
  }
}
"""


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    r1.net.skip_unified_vtysh = True
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_load_whose_vtysh_goes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_ok(r1)
    with backend_init_held(r1):
        held_ok(r1)
    # the end of the session is the end of the load
    wait_first_config(r1, timeout=20)
    assert startup_config(r1) == LOADED


def test_refused_load(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    held_ok(r1)
    write_daemon_file(r1, FRR_CONF, REFUSED)
    status, out, err = r1.net.cmd_status("vtysh -b", warn=False)
    assert status != 0, "vtysh -b accepted the file:\n%s%s" % (out, err)
    wait_first_config(r1, timeout=20)
    assert startup_config(r1) == LOADED
    holds = adapter_lines(r1, "Holds-Config")
    assert holds.get("zebra") == "no" and holds.get("staticd") == "no", holds
    state = running_config(r1)
    assert state and state.startswith(NOT_WHOLE), state
    route_ok(r1)
