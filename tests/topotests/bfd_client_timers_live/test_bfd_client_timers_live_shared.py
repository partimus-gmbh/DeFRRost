#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BFD session that falls back to one client runs with that client's last
settings (test_bfd_client_timers_live for a session that had one client
all along). r1 and r2 run a model bgpd with BFD for the neighbor, detect
multiplier 3 and intervals of 1000 ms. On r1, staticd registers the same
session as well (a static route through r2 with bfd), so that two clients
hold it.

- bgpd's detect multiplier 5 while staticd holds the session too: the
  shared session runs the defaults, not the settings of either client
  (a client changes nothing but the profile there).
- staticd's route removed: bgpd is the session's only client, and r2 sees
  r1's multiplier 5 on the same session.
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

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd, pytest.mark.staticd]

R1 = "192.168.1.1"
R2 = "192.168.1.2"
STATIC_PREFIX = "10.9.9.0/24"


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


def notifications(router, address):
    """How many notifications router's bfdd sent its clients for the
    session to address: bfdd answers each registration with one."""
    out = json.loads(router.vtysh_cmd("show bfd peer %s counters json" % address))
    return out["zebra-notifications"]


def bfd_timers(router, address, multiplier, rx, tx):
    "router's BFD timers for its BGP neighbor address."
    edit_ok(
        router,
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
                                    "address": address,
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


def registered(what, configure):
    """Run configure on r1 and wait until r1's bfdd processed the
    registration it makes (one notification more for the session to r2)."""
    r1 = get_topogen().gears["r1"]
    count = notifications(r1, R2)
    configure(r1)

    def check():
        now = notifications(r1, R2)
        return None if now > count else "r1's bfdd sent %s notifications" % now

    wait_for(check, "r1's bfdd did not process the registration of %s" % what)


def r2_sees(multiplier, before=None):
    """A check: r2's BFD peer r1 is up with r1's multiplier as remote value,
    and, with before (a bfd_peer()), the same session."""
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
        if got.get("remote-detect-multiplier") != multiplier:
            return "r2 sees multiplier %s, not %s" % (
                got.get("remote-detect-multiplier"),
                multiplier,
            )
        return None

    return check


def test_the_session_comes_up_with_bgp_alone():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(r2_sees(3), "r1's BFD session never came up at r2")


def test_staticd_shares_the_session_bgp_changes_its_multiplier():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    registered(
        "the static route",
        lambda r1: r1.vtysh_cmd(
            "configure terminal\nip route %s %s bfd" % (STATIC_PREFIX, R2)
        ),
    )
    registered(
        "bgpd's multiplier 5",
        lambda r1: bfd_timers(r1, R2, 5, 1000, 1000),
    )
    peer = bfd_peer(tgen.gears["r1"], R2)
    got = {
        key: peer.get(key)
        for key in ("detect-multiplier", "transmit-interval", "receive-interval")
    }
    want = {"detect-multiplier": 3, "transmit-interval": 300, "receive-interval": 300}
    assert got == want, "r1's shared session runs a client's settings: %s" % got


def test_staticd_leaves_bgp_s_multiplier_runs():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    before = bfd_peer(tgen.gears["r2"], R1)
    tgen.gears["r1"].vtysh_cmd(
        "configure terminal\nno ip route %s %s" % (STATIC_PREFIX, R2)
    )
    wait_for(
        r2_sees(5, before),
        "the session left to bgpd alone does not run bgpd's multiplier",
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
