#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
What a neighbor hears when bgpd ends on SIGTERM, or when the instance is deleted.

    r1 (65001), ends --- r2 (65002)

A neighbor that was told of no family whose routes stay (RFC 4724 section 3, a helper)
gets a Cease (RFC 4271 section 8), as a Hard Reset where both sides have the N bit
(RFC 8538). One that was told of a family gets none: the end of the connection alone
lets it keep the routes (RFC 4724 section 4.2, RFC 9494 section 4.2).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import start_router_daemons, stop_router_daemons
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

START = 60
R1, R2 = "192.168.12.1", "192.168.12.2"
PREFIX = "10.1.0.0/24"
BGP = vrf_xpath("default", "/frr-bgp:bgp")
CLOSED = "closed"
# the tree of r1, which the delete of its instance takes away
INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
    "ebgp-requires-policy": False,
    "network-requires-rib-route": False,
    "neighbor": [
        {"address": R2, "remote-as": "external", "timers": {"connect-retry": 1}}
    ],
    "address-family": {"ipv4-unicast": {"network": [{"prefix": PREFIX}]}},
}


def setup_module(mod):
    def build(tgen):
        switch = tgen.add_switch("s1")
        for name in ("r1", "r2"):
            switch.add_link(tgen.add_router(name))

    tgen = Topogen(build, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def router(name):
    return get_topogen().gears[name]


def seen_by_r2():
    "The session with r1, as r2 shows it."
    out = router("r2").vtysh_cmd("show bgp neighbors %s json" % R1, isjson=True)
    return out.get(R1, {})


def connections():
    "How often the session came up, 0 while it is down."
    session = seen_by_r2()
    if session.get("bgpState") != "Established":
        return 0
    return session["connectionsEstablished"]


def stale():
    "For each path that r2 has of the prefix, whether it is a stale one."
    out = router("r2").vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX, isjson=True)
    return [path.get("stale", False) for path in out.get("paths", [])]


def heard():
    "What ended the session for r2: its reset, and the NOTIFICATION if there was one."
    session = seen_by_r2()
    if session.get("bgpState") == "Established":
        return None
    reset = session.get("lastResetDueTo")
    if reset in ("Peer closed the session", "NSF peer closed the session"):
        return CLOSED
    return session.get("lastNotificationReason"), session.get(
        "lastNotificationHardReset"
    )


def configure(mode, neighbor_mode, n_bit, stale_time):
    "Both sides have these settings in a session that is new, and r2 has the route."
    for name, own in (("r1", mode), ("r2", neighbor_mode)):
        leaves = {"mode": own, "notification": n_bit}
        if name == "r1":
            leaves["long-lived-stale-time"] = stale_time
        edits_ok(
            router(name),
            [
                ("remove", BGP + "/graceful-restart", None),
                (
                    "merge",
                    BGP + "/graceful-restart",
                    {
                        "frr-bgp:graceful-restart": {
                            leaf: value
                            for leaf, value in leaves.items()
                            if value is not None
                        }
                    },
                ),
            ],
        )
    topotest.expect_within(lambda: connections() > 0, True, START, "the session")
    before = connections()
    router("r2").vtysh_cmd("clear bgp *")
    topotest.expect_within(
        lambda: connections() > before, True, START, "the session with the settings"
    )
    topotest.expect_within(stale, [False], START, "r2 has the route")


def reason(subcode, n_bit):
    return "Cease/" + subcode, n_bit


@pytest.mark.parametrize("n_bit", [False, True])
@pytest.mark.parametrize("neighbor_mode", ["helper", "restarter"])
@pytest.mark.parametrize("mode", ["helper", "restarter"])
def test_stop(mode, neighbor_mode, n_bit):
    configure(mode, neighbor_mode, n_bit, None)
    stop_router_daemons(get_topogen(), "r1", ["bgpd"])
    try:
        want = CLOSED if mode == "restarter" else reason("Peer De-configured", n_bit)
        topotest.expect_within(heard, want, START, "what r2 heard")
        kept = [True] if mode == "restarter" else []
        topotest.expect_within(stale, kept, START, "what r2 keeps")
    finally:
        start_router_daemons(get_topogen(), "r1", ["bgpd"])


@pytest.mark.parametrize("n_bit", [False, True])
def test_stop_of_a_helper_with_a_long_lived_stale_time(n_bit):
    "The long-lived capability named the family: r2 gets no NOTIFICATION."
    configure("helper", "helper", n_bit, 60)
    stop_router_daemons(get_topogen(), "r1", ["bgpd"])
    try:
        topotest.expect_within(heard, CLOSED, START, "what r2 heard")
    finally:
        start_router_daemons(get_topogen(), "r1", ["bgpd"])


@pytest.mark.parametrize("neighbor_mode", ["helper", "disable"])
@pytest.mark.parametrize("mode", ["helper", "disable"])
def test_stop_without_graceful_restart_on_a_side(mode, neighbor_mode):
    "A Cease in each case, a Hard Reset only where both sides sent the N bit."
    configure(mode, neighbor_mode, True, None)
    stop_router_daemons(get_topogen(), "r1", ["bgpd"])
    try:
        want = reason("Peer De-configured", mode == neighbor_mode == "helper")
        topotest.expect_within(heard, want, START, "what r2 heard")
        topotest.expect_within(stale, [], START, "what r2 keeps")
    finally:
        start_router_daemons(get_topogen(), "r1", ["bgpd"])


@pytest.mark.parametrize("mode", ["helper", "restarter"])
def test_end_of_the_instance(mode):
    "bgpd goes on, its instance is deleted."
    configure(mode, "helper", True, None)
    edits_ok(router("r1"), [("delete", BGP, None)])
    try:
        want = (
            CLOSED if mode == "restarter" else reason("Administrative Shutdown", True)
        )
        topotest.expect_within(heard, want, START, "what r2 heard")
        kept = [True] if mode == "restarter" else []
        topotest.expect_within(stale, kept, START, "what r2 keeps")
    finally:
        edits_ok(router("r1"), [("merge", BGP, {"frr-bgp:bgp": INSTANCE})])


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
