#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A load of frr.conf that fails ends mgmtd's startup configuration as a
load that succeeds: zebra and staticd get their first configuration when
it ends, not at the bound.

mgmtd restarts alone and `vtysh -b` loads a file whose YANG section
mgmtd refuses: the load is refused whole, its text part is not applied
either. zebra and staticd hold nothing of mgmtd's, so running, which is
not whole, is their first configuration.
"""

import os
import sys

import pytest
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from lib.static_sids import has_sid

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    FRR_CONF,
    SID,
    LOADED,
    NOT_WHOLE,
    adapter_lines,
    held_ok,
    restart_mgmtd,
    running_config,
    startup_config,
    wait_first_config,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

REFUSED = """segment-routing
 srv6
  static-sids
   sid fcbb:bbbb:1:fe09::/64 locator MAIN behavior uN
  !
 !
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
    # one request: the refused section refuses the text part with it
    assert "load-answer refused" in out + err, out + err
    assert not has_sid(r1, SID), "the text part of the refused load is applied"
