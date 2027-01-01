#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
A daemon whose connection to zebra ends asks for its BFD sessions again. bfdd
takes them down with the connection, and a daemon without them learns of a dead
neighbor by its own timers only.

Topology: r1 == r2, a link for each daemon that uses BFD: isisd, ospfd, ospf6d,
pimd, bgpd and staticd. The timers of the protocols are 100 s and more, or there
are none.

For each of them, r1 loses the daemon's sessions to zebra alone, and in another
case zebra itself. Then the BFD session of the link is up at both ends again, and
r1's daemon still acts on it: r2 goes silent, and the neighbor is gone at once.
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
from lib.zapi_sessions import end_zapi_sessions, sessions_new, zapi_sessions

pytestmark = [
    pytest.mark.bfdd,
    pytest.mark.bgpd,
    pytest.mark.isisd,
    pytest.mark.ospf6d,
    pytest.mark.ospfd,
    pytest.mark.pimd,
    pytest.mark.staticd,
]

# the place of each daemon's link
LINKS = {"isisd": 0, "ospfd": 1, "ospf6d": 2, "pimd": 3, "bgpd": 4, "staticd": 5}
DAEMONS = ["zebra", "mgmtd", "bfdd"] + [
    (daemon, "--model") if daemon == "bgpd" else daemon for daemon in LINKS
]


def setup_module(mod):
    "Start the routers"
    links = {"s%d" % place: ("r1", "r2") for place in range(len(LINKS))}
    tgen = Topogen(links, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"), DAEMONS)
    tgen.start_router()


def teardown_module(_mod):
    "Stop the routers"
    get_topogen().stop_topology()


def wait_for(check, what, count=60, wait=1):
    "check() is None before count tries are over."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def show(router, command):
    "What router shows as JSON"
    return json.loads(router.vtysh_cmd(command))


def neighbor_there(daemon):
    "Whether r1's daemon has r2 as neighbor, or as the next hop of its route"
    r1 = get_topogen().gears["r1"]
    if daemon == "isisd":
        return " Up " in r1.vtysh_cmd("show isis neighbor")
    if daemon == "ospfd":
        return "Full" in r1.vtysh_cmd("show ip ospf neighbor")
    if daemon == "ospf6d":
        return "Full" in r1.vtysh_cmd("show ipv6 ospf6 neighbor")
    if daemon == "pimd":
        return "10.1.3.2" in r1.vtysh_cmd("show ip pim neighbor")
    if daemon == "bgpd":
        peers = show(r1, "show bgp summary json").get("ipv4Unicast", {})
        peer = peers.get("peers", {}).get("10.1.4.2", {})
        return peer.get("state") == "Established"
    routes = show(r1, "show ip route 10.99.0.0/24 json").get("10.99.0.0/24", [])
    return any(route.get("installed") for route in routes)


def protected(daemon):
    "A check: BFD is up on daemon's link at both ends, and the neighbor is there."

    def check():
        for name in ("r1", "r2"):
            peers = [
                peer.get("status")
                for peer in show(get_topogen().gears[name], "show bfd peers json")
                if peer.get("interface") == "%s-eth%d" % (name, LINKS[daemon])
                # a static route's session names no interface
                or peer.get("peer", "").startswith("10.1.%d." % LINKS[daemon])
            ]
            if peers != ["up"]:
                return "%s: BFD sessions of %s: %s" % (name, daemon, peers)
        if not neighbor_there(daemon):
            return "%s has no neighbor" % daemon
        return None

    return check


@pytest.fixture(autouse=True)
def ready(request):
    """The daemon of a case, or every one, has its neighbor and its BFD session before the case
    begins. A case that failed for another daemon hides none."""
    params = getattr(request.node, "callspec", None)
    daemon = params.params.get("daemon") if params else None
    for daemon in [daemon] if daemon else LINKS:
        wait_for(protected(daemon), "%s at the begin" % daemon, count=90)


def silent_neighbor_goes(daemon):
    "r2 goes silent on daemon's link: r1's daemon gives it up, by BFD alone."
    r2 = get_topogen().gears["r2"]
    r2.cmd_raises("ip link set r2-eth%d down" % LINKS[daemon])
    wait_for(
        lambda: "it is there" if neighbor_there(daemon) else None,
        "%s, r2 silent" % daemon,
        count=20,
        wait=0.5,
    )
    r2.cmd_raises("ip link set r2-eth%d up" % LINKS[daemon])


@pytest.mark.parametrize("daemon", ["isisd", "ospfd"])
def test_no_label_wanted(daemon):
    "Without segment routing a daemon has no session to the label manager."
    sessions = zapi_sessions(get_topogen().gears["r1"], daemon)
    assert len(sessions) == 1, "sessions of %s to zebra: %s" % (daemon, sessions)


@pytest.mark.parametrize("daemon", list(LINKS))
def test_sessions_end(daemon):
    "The daemon's sessions to zebra end, nothing else does."
    r1 = get_topogen().gears["r1"]
    sessions = end_zapi_sessions(r1, daemon)
    wait_for(sessions_new(r1, daemon, sessions), "the sessions of %s" % daemon)
    # a session that is only up for the moment goes within its detection time
    wait_for(protected(daemon), "BFD of %s" % daemon, count=30)
    topotest.sleep(3, "BFD of %s stays" % daemon)
    wait_for(protected(daemon), "BFD of %s, later" % daemon, count=10)
    silent_neighbor_goes(daemon)


def test_zebra_restarts():
    "zebra ends and another one starts: every daemon has its BFD sessions again."
    r1 = get_topogen().gears["r1"]
    sessions = {daemon: zapi_sessions(r1, daemon) for daemon in LINKS}

    r1.net.killRouterDaemons(["zebra"])
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: %s" % error

    for daemon, before in sessions.items():
        wait_for(sessions_new(r1, daemon, before), "the sessions of %s" % daemon)
    for daemon in LINKS:
        wait_for(protected(daemon), "BFD of %s" % daemon)
    for daemon in LINKS:
        silent_neighbor_goes(daemon)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
