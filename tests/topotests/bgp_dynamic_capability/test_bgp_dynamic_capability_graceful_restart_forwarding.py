#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
r2 says in the graceful restart capability that it went on forwarding over a
restart. A capability that it sends when no restart is under way, because a
time in it is changed, does not say that, whatever the configuration of r2 is.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
R2 = "192.168.1.2"


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _heard():
    "What r1 has of the capability: the restart time, the R bit, and whether r2 preserved"
    r1 = get_topogen().gears["r1"]
    peer = r1.vtysh_cmd("show bgp neighbors %s json" % R2, isjson=True)[R2]
    if peer["bgpState"] != "Established":
        return None
    said = peer["neighborCapabilities"]
    return (
        peer["gracefulRestartInfo"]["timers"].get("receivedRestartTimer"),
        said.get("rBitReceived", False),
        said["addressFamiliesByPeer"]["ipv4Unicast"].get("preserved", False),
    )


def _graceful_restart(**settings):
    data = {"graceful-restart": {k.replace("_", "-"): v for k, v in settings.items()}}
    edit_ok(get_topogen().gears["r2"], "merge", BGP, {"frr-bgp:bgp": data})


@pytest.mark.parametrize("preserve", (False, True), ids=("off", "on"))
def test_a_capability_without_a_restart(preserve):
    "The time is changed, and the bit says nothing of a restart that is over"
    r2 = get_topogen().gears["r2"]
    log = os.path.join(r2.gearlogdir, "bgpd.log")
    r2.vtysh_cmd("debug bgp graceful-restart")
    _graceful_restart(preserve_forwarding_state=preserve, restart_time=2)
    edit_ok(r2, "merge", BGP, {"frr-bgp:bgp": {"admin-state": "disable"}})
    begin = os.path.getsize(log)
    # that starts the window of a restart again, with the short time
    edit_ok(r2, "remove", BGP + "/admin-state")

    def _window_over():
        with open(log, errors="replace") as f:
            f.seek(begin)
            return "VRF default: Startup timer expired" in f.read()

    _, over = topotest.run_and_expect(_window_over, True, count=60, wait=1)
    assert over, "the end of the restart"
    _, up = topotest.run_and_expect(
        lambda: _heard() is not None, True, count=60, wait=1
    )
    assert up, "no session"

    _graceful_restart(restart_time=77)
    _, got = topotest.run_and_expect(
        lambda: (_heard() or (0,))[0], 77, count=30, wait=1
    )
    assert got == 77, "r1 did not hear the new time: %s" % got
    assert (
        _heard()[2] is False
    ), "r2 says that it preserved forwarding without a restart"


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
