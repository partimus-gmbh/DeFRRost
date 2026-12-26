#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
bgpd with an unnumbered neighbor ends and is back some seconds later. The router
advertisements that it asked zebra for are how the neighbor finds this router, and
how a host on the link gets its default router.

    r1 ---+--- r2        an unnumbered neighbor of each other
          |
          h1             a host that takes router advertisements

With graceful restart they go on while r1's bgpd is away: neither h1 nor r2 sees
anything of it. Without it they end with bgpd: h1 is told that r1 is no router any
more, and r2 keeps the address of r1, so the session comes back at once.
"""

import json
import os
import re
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
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

MODE = "/frr-vrf:vrf[name='default']/frr-bgp:bgp/graceful-restart/mode"
# seconds: for a session, how long bgpd is away, and until its end is seen
UP, AWAY, SOON = 60, 5, 3


def build_topo(tgen):
    link = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        link.add_link(tgen.gears[name])
    tgen.add_host("h1", "192.168.0.10/24", "via 192.168.0.1")
    link.add_link(tgen.gears["h1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    h1 = tgen.gears["h1"]
    h1.cmd_raises("sysctl -w net.ipv6.conf.h1-eth0.accept_ra=2")
    h1.cmd_raises("sysctl -w net.ipv6.conf.h1-eth0.accept_ra_defrtr=1")
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _link_local(router):
    out = router.cmd_raises("ip -6 -j addr show dev r1-eth0 scope link")
    return json.loads(out)[0]["addr_info"][0]["local"]


def _established(router):
    out = router.vtysh_cmd("show bgp neighbors json", isjson=True)
    return [one.get("bgpState") for one in out.values() if "bgpState" in one] == [
        "Established"
    ]


def _knows(router, address):
    "Whether zebra of router has address as a neighbor on the link."
    name = router.name + "-eth0"
    out = router.vtysh_cmd("show interface %s json" % name, isjson=True)[name]
    return address in json.dumps(out.get("neighborIpAddresses", []))


def _routers_of(host):
    "The default routers a host has from advertisements."
    out = host.cmd_raises("ip -6 route show default")
    return set(re.findall(r"via (fe80:\S+)", out))


def _asked(router):
    "Whether zebra advertises for bgpd."
    out = router.vtysh_cmd("show interface r1-eth0 json", isjson=True)
    return out["r1-eth0"].get("bgpRAConfigured", False)


class Routes:
    "What h1 is told of its default routes until stop()."

    def __init__(self, host):
        self.proc = host.popen(
            ["ip", "-6", "-o", "monitor", "route"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def stop(self):
        "The default routes that went."
        self.proc.send_signal(signal.SIGTERM)
        out, _ = self.proc.communicate(timeout=30)
        return [
            line for line in out.splitlines() if "Deleted" in line and "default" in line
        ]


def _whole(graceful):
    tgen = get_topogen()
    r1, r2, h1 = (tgen.gears[name] for name in ("r1", "r2", "h1"))
    if graceful:
        edit_ok(r1, "merge", MODE, {"frr-bgp:mode": "restarter"})
    for router in (r1, r2):
        topotest.expect_within(
            lambda at=router: _established(at), True, UP, "%s: up" % router.name
        )
    address = _link_local(r1)
    topotest.expect_within(
        lambda: address in _routers_of(h1), True, UP, "h1 has r1 as a router"
    )
    assert _knows(r2, address)
    return r1, r2, h1, address


def _end(router, end):
    if end == "killed":
        router.net.killRouterDaemons(["bgpd"])
    else:
        router.net.stopRouterDaemons(["bgpd"])


def _start(router):
    error = router.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", error


@pytest.mark.parametrize("end", ("killed", "stopped"))
@pytest.mark.parametrize("graceful", (False, True), ids=("plain", "graceful"))
def test_bgpd_is_back(graceful, end):
    "See the head of the file."
    r1, r2, h1, address = _whole(graceful)
    routes = Routes(h1)
    try:
        _end(r1, end)
        ended = time.monotonic()
        if not graceful:
            topotest.expect_within(
                lambda: (_asked(r1), address in _routers_of(h1)),
                (False, False),
                SOON,
                "the advertisements end with bgpd",
            )
        while time.monotonic() < ended + AWAY:
            assert _knows(r2, address)
            assert not graceful or _asked(r1)
            time.sleep(0.5)
        began = time.monotonic()
        _start(r1)
        started = time.monotonic()
        while not _established(r2) or not _established(r1):
            assert time.monotonic() < started + UP, "the session does not come back"
            time.sleep(0.1)
        logger.info(
            "bgpd %s, %s: the session is up %.1f s behind the start, %.1f s of it to start",
            end,
            "graceful" if graceful else "plain",
            time.monotonic() - began,
            started - began,
        )
        topotest.expect_within(
            lambda: (_asked(r1), address in _routers_of(h1)),
            (True, True),
            UP,
            "the advertisements are there",
        )
    finally:
        gone = routes.stop()
        if graceful:
            edit_ok(r1, "remove", MODE)
    if graceful:
        assert not gone, "h1 lost a default route"


@pytest.mark.parametrize("end", ("killed", "stopped"))
def test_bgpd_is_back_at_once(end):
    """zebra is held over the end of one bgpd and the start of the next, so both wait
    for it: what the new one asks for is there and stays."""
    r1, r2, _, _ = _whole(False)
    zebra = dict(r1.net.listDaemons())["zebra"]
    goes_on = threading.Timer(4, zebra.signal, [signal.SIGCONT])
    assert zebra.signal(signal.SIGSTOP)
    goes_on.start()
    try:
        _end(r1, end)
        _start(r1)
    finally:
        goes_on.join()
    topotest.expect_within(
        lambda: (_asked(r1), _established(r1), _established(r2)),
        (True, True, True),
        UP,
        "r1 and r2 are up again",
    )
    until = time.monotonic() + AWAY
    while time.monotonic() < until:
        assert _asked(r1) and _established(r1)
        time.sleep(0.5)
