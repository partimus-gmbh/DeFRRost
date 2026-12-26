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
     |
     +---- r3     gets the routes from r1
     +---- h1     takes the connection of r1's bgpd and says nothing
     +---- 192.168.1.5, a neighbor that is not there

sharpd of r2 has the routes, r2's bgpd gives them to r1. r1 is watched.
"""

import json
import os
import signal
import subprocess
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
R1, R2, R3, H1, NOBODY = ("192.168.1.%d" % i for i in range(1, 6))
SHARP = "sharp %s routes 10.0.0.0 "
# seconds: for the routes to come, to go, and how long they are watched then
COME, GO, WATCHED = 240, 60, 10
# how long zebra is held in the end of one bgpd and the start of the next, in seconds
HELD = 4


def build_topo(tgen):
    link = tgen.add_switch("s1")
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
        link.add_link(tgen.gears[name])
    tgen.add_host("h1", H1 + "/24", "via 192.168.1.1")
    link.add_link(tgen.gears["h1"])
    tgen.add_switch("s2").add_link(tgen.gears["r2"])


def _install(r2):
    r2.vtysh_cmd(SHARP % "install" + "nexthop 192.168.2.3 %d" % ROUTES)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(extra_daemons=["sharpd"] if name == "r2" else [])
    tgen.start_router()
    _install(tgen.gears["r2"])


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


def _bgp_state(router, neighbor):
    out = router.vtysh_cmd("show bgp neighbors %s json" % neighbor, isjson=True)
    return out.get(neighbor, {}).get("bgpState")


def test_a_neighbor_that_reads_late():
    """bgpd of r3 stands still, and what r1 sends stays in the sockets: the withdrawal of
    each route and each one anew. r1's bgpd ends. The news stands behind the updates, so
    r3 sees it when it has read them, and all routes of r1 go then."""
    r1 = _whole()
    r2, r3 = (get_topogen().gears[name] for name in ("r2", "r3"))
    topotest.expect_within(lambda: _kernel(r3), ROUTES, COME, "r3 has every route")
    late = dict(r3.net.listDaemons())["bgpd"]
    assert late.signal(signal.SIGSTOP)
    try:
        r2.vtysh_cmd(SHARP % "remove" + str(ROUTES))
        topotest.expect_within(lambda: _state(r1), NONE, COME, "r1 without the routes")
        _install(r2)
        _whole()
        END["stopped"](r1)
        topotest.expect_within(lambda: _state(r1), NONE, GO, "r1 without its bgpd")
        unread = r3.cmd("ss -Htn state all '( sport = :179 or dport = :179 )'")
    finally:
        assert late.signal(signal.SIGCONT)
        began = time.monotonic()
    try:
        while _bgp_state(r3, R1) == "Established":
            assert time.monotonic() < began + GO, "r3 does not see the end"
            time.sleep(0.02)
        seen = time.monotonic()
        topotest.expect_within(lambda: _kernel(r3), 0, GO, "r3 without r1's routes")
        logger.info(
            "r3 sees the end after %.2f s, its routes are gone after %.2f s, unread:\n%s",
            seen - began,
            time.monotonic() - began,
            unread,
        )
    finally:
        _start(r1)
    _whole()


MUTE = r"""
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", 179))
s.listen()
print("ready", flush=True)
connection = s.accept()[0]
got = b""
while True:
    data = connection.recv(4096)
    if not data:
        break
    got += data
# the types of the messages, then the end of the connection
types = []
while got:
    types.append(got[18])
    got = got[int.from_bytes(got[16:18], "big") :]
print(types, flush=True)
"""


def test_neighbors_that_are_not_up():
    """h1 has r1's OPEN and does not answer it: it hears of the end like the others. For
    the neighbor that is not there bgpd has a socket at most, and ends as well."""
    r1 = _whole()
    mute = (
        get_topogen()
        .gears["h1"]
        .popen(
            ["python3", "-I", "-S", "-u", "-c", MUTE],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    )
    try:
        assert mute.stdout.readline().strip() == "ready", mute.stderr.read()
        topotest.expect_within(
            lambda: _bgp_state(r1, H1), "OpenSent", 30, "r1 has sent its OPEN to h1"
        )
        logger.info("the neighbor that is not there: %s", _bgp_state(r1, NOBODY))
        watch = Watch(r1)
        END["stopped"](r1)
        topotest.expect_within(lambda: _state(r1), NONE, GO, "r1 without its bgpd")
        told, gone = watch.stop()
        out, err = mute.communicate(timeout=10)
        # an OPEN and a NOTIFICATION, and behind them the end
        assert out.strip() == "[1, 3]", out + err
    finally:
        mute.kill()
        _start(r1)
    assert set(told) == {R2, R3, H1}
    assert max(told.values()) < gone, "told %s, gone %s" % (told, gone)
    _whole()
