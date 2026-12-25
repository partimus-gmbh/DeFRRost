#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The wait of a graceful restart ends once, with and without
advertise-after-fib-install.

r1 is the restarter. r2 is directly connected, and there is no router at the
address of r1's multihop neighbor. So r1 waits in two tiers: for r2, then for
the multihop neighbor until select-defer-time is over.

- its bgpd starts again: the second tier ends at its time, and no timer is
  started after it.
- r2 starts again when the wait of r1 is over: r1 waits for nobody again. While
  a timer of the wait runs, r1 selects no path of a route that comes.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R2_IP = "192.168.1.2"
R2_NET = "203.0.113.0/24"
# r1's select-defer-time
DEFER = 10
# What the selection deferral timers call when they expire
DEFERRAL_TIMER_FUNC = "bgp_graceful_deferral_timer_expire"


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        switch.add_link(tgen.add_router(name))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def restart_bgpd(router):
    router.net.killRouterDaemons(["bgpd"])
    error = router.net.startRouterDaemons(["bgpd"])
    assert not error, "%s: starting bgpd: %s" % (router.name, error)


def deferral_timers(router):
    "The selection deferral timers that bgpd of router has scheduled."
    output = router.vtysh_cmd("show event timers", daemon="bgpd")
    return [line for line in output.splitlines() if DEFERRAL_TIMER_FUNC in line]


def second_tier_open(router):
    "Whether the timer of the second tier runs, of any family."

    def has(node):
        if isinstance(node, dict):
            return "selectionDeferralTier2TimerRemaining" in node or any(
                has(value) for value in node.values()
            )
        return isinstance(node, list) and any(has(value) for value in node)

    return has(
        router.vtysh_cmd(
            "show bgp neighbors %s graceful-restart json" % R2_IP, isjson=True
        )
    )


def wait_is_open(router):
    vrfs = router.vtysh_cmd("show bgp vrfs json", isjson=True).get("vrfs", {})
    return {
        "pending": bool(vrfs.get("default", {}).get("grRouteSyncPending")),
        "timers": deferral_timers(router),
    }


def r2_is_back(r1, uptime_of):
    "Whether r1 has a session with r2 that began after uptime_of."
    peer = r1.vtysh_cmd("show bgp neighbors %s json" % R2_IP, isjson=True)
    peer = peer.get(R2_IP, {})
    return (
        peer.get("bgpState") == "Established"
        and peer.get("connectionsEstablished", 0) > uptime_of
    )


@pytest.mark.parametrize("fib", [False, True], ids=["at-once", "after-install"])
def test_wait_ends_once(fib):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    edit_ok(
        r1,
        "merge",
        vrf_xpath("default"),
        {
            "frr-vrf:vrf": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {"advertise-after-fib-install": fib},
                }
            ]
        },
    )
    restart_bgpd(r1)
    topotest.expect_within(
        lambda: second_tier_open(r1), True, 60, "r1: the second tier is open"
    )
    ended = {"pending": False, "timers": []}
    topotest.expect_within(
        lambda: wait_is_open(r1),
        ended,
        DEFER + 5,
        "r1: the wait that the multihop neighbor does not end",
    )
    topotest.run_and_expect(
        lambda: "bgp" in r1.run("ip route show %s" % R2_NET),
        True,
        count=30,
        wait=1,
    )

    before = r1.vtysh_cmd("show bgp neighbors %s json" % R2_IP, isjson=True)
    sessions = before[R2_IP]["connectionsEstablished"]
    restart_bgpd(r2)
    topotest.expect_within(
        lambda: r2_is_back(r1, sessions), True, 60, "r1: the session with r2 is back"
    )
    assert wait_is_open(r1) == ended, "r1: its wait, when r2 has started again"


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
