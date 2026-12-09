#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BFD session that only one client holds (no `peer` node in bfdd, no
other client) takes the client's new detect multiplier and intervals while
it runs (bfdd_dest_register(), bfd_session_update_client_config()): new
intervals by a poll sequence (RFC 5880 6.8.3), the session stays up.

r1 and r2 run a model bgpd with BFD for the neighbor and timers of their
own. r1 changes its timers on the live session (the neighbor's
bfd/detect-multiplier, receive-interval and transmit-interval), and back
to the defaults. Seen at r2: its BFD peer r1 shows the new remote values, with
the same discriminators (the session was not made again) and up; r2's BGP
session to r1 keeps its connection and its uptime.

Detect times, so that a loaded runner does not take the session down: r2
detects r1 after r1's multiplier times r2's receive interval of 1000 ms
(3 s, 5 s, 3 s); r1 detects r2 after 3 times 1000 ms (r2's transmit
interval).
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd]

R1 = "192.168.1.1"
R2 = "192.168.1.2"


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=["bfdd", ("bgpd", "--model")])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def wait_for(check, what):
    "Run check until it answers None, at most 60 times a second apart."
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "%s: %s" % (what, result)


def bfd_peer(router, address):
    "router's bfdd session to address (show bfd peers json), {} if none."
    for peer in json.loads(router.vtysh_cmd("show bfd peers json")):
        if peer.get("peer") == address:
            return peer
    return {}


def bgp_session(router, address):
    "What tells one BGP session from the next: connections, uptime."
    got = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))
    got = got.get(address, {})
    return {
        "state": got.get("bgpState"),
        "connections": got.get("connectionsEstablished", 0),
        "up": got.get("bgpTimerUpMsec", 0),
    }


def r2_sees(multiplier, rx, tx, before=None):
    """A check: r2's BFD peer r1 is up with r1's multiplier and intervals
    as remote values, and, with before (a bfd_peer()), the same session."""
    r2 = get_topogen().gears["r2"]

    def check():
        got = bfd_peer(r2, R1)
        if got.get("status") != "up":
            return "r2's BFD peer r1 is %s" % got.get("status")
        if before and (got.get("id"), got.get("remote-id")) != (
            before.get("id"),
            before.get("remote-id"),
        ):
            return "the BFD session was made again: %s -> %s" % (
                (before.get("id"), before.get("remote-id")),
                (got.get("id"), got.get("remote-id")),
            )
        wanted = {
            "remote-detect-multiplier": multiplier,
            "remote-receive-interval": rx,
            "remote-transmit-interval": tx,
        }
        for key, value in wanted.items():
            if got.get(key) != value:
                return "r2 sees %s %s, not %s" % (key, got.get(key), value)
        return None

    return check


def bgp_stays(before):
    "A check: r2's BGP session to r1 is the one of before, up 3 s longer."
    r2 = get_topogen().gears["r2"]

    def check():
        now = bgp_session(r2, R1)
        if now["state"] != "Established":
            return "r2's BGP session to r1 is %s" % now["state"]
        if now["connections"] != before["connections"]:
            return "r2's BGP session to r1 was replaced: %s -> %s" % (before, now)
        if now["up"] < before["up"] + 3000:
            return "r2's BGP uptime %s ms, waiting for %s" % (
                now["up"],
                before["up"] + 3000,
            )
        return None

    return check


def change(multiplier, rx, tx):
    "r1's timers for r2, one edit on the live session."
    edit_ok(
        get_topogen().gears["r1"],
        "merge",
        "/frr-services:services",
        {
            "frr-services:services": {
                "l3vpn": [
                    {
                        "name": "default",
                        "frr-bgp:bgp": {
                            "neighbor": [
                                {
                                    "address": R2,
                                    "bfd": {
                                        "detect-multiplier": multiplier,
                                        "receive-interval": rx,
                                        "transmit-interval": tx,
                                    },
                                }
                            ]
                        },
                    }
                ]
            }
        },
    )


def test_sessions_come_up():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(r2_sees(3, 1000, 1000), "r1's BFD session never came up at r2")

    def established():
        state = bgp_session(tgen.gears["r2"], R1)["state"]
        return None if state == "Established" else "r2's BGP is %s" % state

    wait_for(established, "BGP never came up")


@pytest.mark.parametrize(
    "multiplier,rx,tx",
    [(5, 500, 500), (3, 300, 300)],
    ids=["new-timers", "back-to-defaults"],
)
def test_new_timers_reach_the_live_session(multiplier, rx, tx):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    before_bfd = bfd_peer(r2, R1)
    before_bgp = bgp_session(r2, R1)
    change(multiplier, rx, tx)
    wait_for(
        r2_sees(multiplier, rx, tx, before_bfd),
        "r1's new timers did not reach its running BFD session",
    )
    wait_for(bgp_stays(before_bgp), "the change of BFD timers touched BGP")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
