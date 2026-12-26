#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
bgpd of a router with many routes ends without graceful restart: all of them leave
the kernel. And one that is back at once, as watchfrr starts it: it says them again
while zebra may still take away those of the one before, and nothing it said is lost.

    r1 --- r2 --- (the next hop of the routes)

sharpd of r2 has the routes, r2's bgpd gives them to r1. r1 is watched.
"""

import json
import os
import signal
import sys
import threading
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.bgp_end_watch import Watch
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.sharpd]

ROUTES = 20000
R2 = "192.168.1.2"
# seconds: for the routes to come, to go, and how long they are watched then
COME, GO, WATCHED = 240, 60, 10
# how long zebra is held in the end of one bgpd and the start of the next, in seconds
HELD = 4


def build_topo(tgen):
    for name in ("r1", "r2"):
        tgen.add_router(name)
    link = tgen.add_switch("s1")
    link.add_link(tgen.gears["r1"])
    link.add_link(tgen.gears["r2"])
    tgen.add_switch("s2").add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(extra_daemons=["sharpd"] if name == "r2" else [])
    tgen.start_router()
    tgen.gears["r2"].vtysh_cmd(
        "sharp install routes 10.0.0.0 nexthop 192.168.2.3 %d" % ROUTES
    )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _kernel(router):
    "How many routes from BGP the kernel of router has."
    return int(router.cmd_raises("ip route show proto bgp | wc -l"))


def _zebra(router):
    "How many routes from BGP zebra has, and how many of them are in the kernel."
    summary = json.loads(router.vtysh_cmd("show ip route summary json"))
    found = [one for one in summary["routes"] if one["type"] == "ebgp"]
    return (found[0]["rib"], found[0]["fib"]) if found else (0, 0)


def _state(router):
    return _kernel(router), _zebra(router)


ALL, NONE = (ROUTES, (ROUTES, ROUTES)), (0, (0, 0))


def _whole():
    r1 = get_topogen().gears["r1"]
    topotest.expect_within(lambda: _state(r1), ALL, COME, "r1 has every route")
    return r1


def _start(router):
    error = router.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", error


END = {
    "killed": lambda router: router.net.killRouterDaemons(["bgpd"]),
    "stopped": lambda router: router.net.stopRouterDaemons(["bgpd"]),
}


@pytest.mark.parametrize("end", END)
def test_all_go(end):
    """With bgpd goes all it told zebra. A bgpd that ends by itself has told r2 before the
    first route goes, however many there are to take down."""
    r1 = _whole()
    watch = Watch(r1)
    began = time.monotonic()
    END[end](r1)
    ended = time.monotonic()
    try:
        while _kernel(r1) and time.monotonic() < ended + GO:
            pass
        now = time.monotonic()
        logger.info(
            "%d routes, bgpd %s: it is gone after %.2f s, the last route after %.2f s",
            ROUTES,
            end,
            ended - began,
            now - began,
        )
        topotest.expect_within(lambda: _state(r1), NONE, 5, "r1 without its bgpd")
        told, gone = watch.stop()
    finally:
        _start(r1)
    before = gone - told[R2]
    logger.info("bgpd %s: the first route goes %.4f s behind r2's news", end, before)
    assert end == "killed" or before > 0, "told %s, gone %s" % (told, gone)
    _whole()


@pytest.mark.parametrize("held", (False, True), ids=("zebra-runs", "zebra-held"))
@pytest.mark.parametrize("end", END)
def test_back_at_once(end, held):
    """The next bgpd comes at once. zebra-held: both the end of the old one and the
    HELLO of the new one wait for zebra."""
    r1 = _whole()
    zebra = dict(r1.net.listDaemons())["zebra"]
    goes_on = threading.Timer(HELD, zebra.signal, [signal.SIGCONT])
    if held:
        assert zebra.signal(signal.SIGSTOP)
        goes_on.start()
    try:
        END[end](r1)
        _start(r1)
    finally:
        if held:
            goes_on.join()
    _whole()
    until = time.monotonic() + WATCHED
    while time.monotonic() < until:
        assert _state(r1) == ALL
        time.sleep(1)
