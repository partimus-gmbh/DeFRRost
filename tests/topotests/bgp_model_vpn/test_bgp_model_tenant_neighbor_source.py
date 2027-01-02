#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The source
interface of a tenant's neighbor moves to another VRF, the outgoing and
the incoming connection tested apart. Which VRF an interface is in is
kernel state: the rules take the tree, bgpd shows the interface as not in
the VRF ("interfacesNotInVrf" of show bgp vrf red neighbors json) and the
session does not come up until the interface is back.

r1 runs bgpd --model with the base instance (AS 65001, r2 its neighbor)
and the tenant RED (the base instance's AS) on the VRF red: r1-eth1
(192.0.2.1/24) toward r3 (AS 65003) at 192.0.2.2, and the dummy
red-src (10.0.1.5) that is RED's source interface toward r3. The VRF blue
is where red-src moves.

- Outgoing: r3 is passive toward 10.0.1.5 (a route to it via r1). RED's
  neighbor r3 opens its connection from red-src: up. The session shut,
  red-src moved to blue, the session enabled: r1 opens no connection
  (bgp_update_source() finds no red-src in red), r3 stays down, r1 shows
  red-src as not in red. red-src back in red: the session comes up, r1
  shows nothing.
- Incoming: RED's neighbor is passive, r3 connects to 192.0.2.1. Up while
  red-src is in red. The session shut, red-src moved to blue, the session
  enabled: r1 takes r3's connection and closes it when it takes the local
  address (bgp_getsockname() looks up red-src in red, and says so in the
  log), r3 stays down, r1 shows red-src as not in red. red-src back in
  red: the session comes up.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok, edit_ok
from tenant_lib import (
    backend,
    established,
    make_vrf,
    same_session,
    session,
    wait_for,
)
from tenant_neighbor_lib import (
    ADMIN_SHUTDOWN,
    BASE_AS,
    CE,
    R1,
    away,
    back_up,
    commit_base,
    commit_red,
    log_length,
    log_since,
    make_red,
    red_path,
    start,
    stays_down,
    talks_to,
    told,
    peer_merge,
    peer_remove,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

SOURCE = "red-src"
SOURCE_ADDRESS = "10.0.1.5"
AWAY = {"sourceInterface": SOURCE}
# bgp_connect_success(), bgpd/bgp_fsm.c: an incoming connection whose local
# address bgpd cannot take (bgp_getsockname()) is closed
CLOSED = "bgp_getsockname(): failed for peer %s" % CE

# r2's session to the base instance before the tenant
BEFORE = {}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 to r2 on s1, to r3 on s2."
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = start(request, {"s1": ("r1", "r2"), "s2": ("r1", "r3")})
    yield tgen
    tgen.stop_topology()


def move_source(r1, vrf):
    "red-src into the VRF vrf, up, with its address (an interface that moves goes down and up)."
    r1.cmd_raises("ip link set %s master %s" % (SOURCE, vrf))
    r1.cmd_raises("ip link set %s up" % SOURCE)
    r1.cmd_raises("ip addr replace %s/32 dev %s" % (SOURCE_ADDRESS, SOURCE))


def red_neighbor(r1, **leaves):
    "RED's neighbor r3 with leaves, merged."
    entry = {"address": CE, "remote-as": 65003}
    entry.update(leaves)
    commit_red(r1, neighbor=[entry])


def shut_and_move(r1, r3, address, vrf):
    """RED's neighbor shut (r3 is told at address), red-src moved to vrf
    (bgpd shows it as not in red: it knows the move), the neighbor enabled
    again. r3's session state and the length of r1's bgpd log before the
    enable."""
    before = session(r3, address)
    red_neighbor(r1, **{"admin-state": "disable"})
    wait_for(told(r3, address, before, ADMIN_SHUTDOWN), "r3 was not told the shutdown")
    move_source(r1, vrf)
    wait_for(away(r1, CE, AWAY), "r1 does not show red-src as away")
    before, at = session(r3, address), log_length(r1)
    edit_ok(r1, "remove", red_path("/neighbor[address='%s']/admin-state" % CE))
    return before, at


def logged(router, at, text):
    "A check: router's bgpd logged text since the length at of its log."

    def check():
        if any(text in line for line in log_since(router, at)):
            return None
        return "%s: no %r in bgpd's log" % (router.name, text)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_base_session_and_the_vrfs(tgen):
    """The base instance with r2; red with r1-eth1 and red-src, blue; r3
    passive toward red-src's address, which it reaches via r1."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    commit_base(r1)
    wait_for(established(r2, R1), "r2 never reached r1")
    BEFORE.update(session(r2, R1))
    make_red(r1, ("r1-eth1",))
    make_vrf(r1, "blue", 20, "10.0.2.1")
    r1.cmd_raises("ip link add %s type dummy" % SOURCE)
    move_source(r1, "red")
    r3.cmd_raises("ip route add %s/32 via %s" % (SOURCE_ADDRESS, R1))
    peer_remove(r3, "/neighbor[address='%s']" % R1)
    peer_merge(
        r3,
        neighbor=[
            {
                "address": SOURCE_ADDRESS,
                "remote-as": "external",
                "transport": {"passive-mode": True},
                "connected-check": False,
            }
        ],
    )


def test_outgoing_from_the_source_interface(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    red_neighbor(r1, transport={"source-interface": SOURCE})
    wait_for(talks_to(r3, SOURCE_ADDRESS, BASE_AS), "r3 does not talk to RED", count=90)
    wait_for(away(r1, CE, {}), "r1 shows red-src as away")


def test_outgoing_after_the_source_interface_moved(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    before, _ = shut_and_move(r1, r3, SOURCE_ADDRESS, "blue")
    wait_for(away(r1, CE, AWAY), "r1 does not show red-src as away")
    wait_for(stays_down(r3, SOURCE_ADDRESS), "r1 connected without red-src")
    move_source(r1, "red")
    wait_for(back_up(r3, SOURCE_ADDRESS, before), "r3 did not come back", count=90)
    wait_for(away(r1, CE, {}), "r1 still shows red-src as away")


def test_incoming_with_the_source_interface(tgen):
    """RED's neighbor passive, r3 active toward 192.0.2.1 (its passive
    neighbor at red-src's address goes)."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    red_neighbor(r1, transport={"passive-mode": True})
    peer_remove(r3, "/neighbor[address='%s']" % SOURCE_ADDRESS)
    peer_merge(
        r3,
        neighbor=[
            {"address": R1, "remote-as": "external", "timers": {"connect-retry": 1}}
        ],
    )
    wait_for(talks_to(r3, R1, BASE_AS), "r3 does not reach RED", count=90)
    wait_for(away(r1, CE, {}), "r1 shows red-src as away")


def test_incoming_after_the_source_interface_moved(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before, at = shut_and_move(r1, r3, R1, "blue")
    wait_for(away(r1, CE, AWAY), "r1 does not show red-src as away")
    wait_for(logged(r1, at, CLOSED), "r1 did not close r3's connection")
    wait_for(stays_down(r3, R1), "r1 took r3's connection without red-src")
    move_source(r1, "red")
    wait_for(back_up(r3, R1, before), "r3 did not come back", count=90)
    wait_for(away(r1, CE, {}), "r1 still shows red-src as away")
    wait_for(same_session(r2, R1, BEFORE), "RED's source touched r2's session")


# bgp_accept(), bgpd/bgp_network.c: an incoming connection whose socket
# cannot be bound to the neighbor's bind interface is closed
NOT_BOUND = "Incoming BGP connection rejected from %s: the socket cannot be bound" % CE


def test_incoming_with_the_bind_interface_away(tgen):
    """red-src moved to blue again, RED's neighbor bound to it
    (bind-interface) instead of sourced from it: r1 rejects r3's
    connection to 192.0.2.1, as it opens none of its own (vrf_bind() fails
    for an interface not in red), and the session does not come up."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    edit_ok(r1, "remove", red_path("/neighbor[address='%s']" % CE))
    move_source(r1, "blue")
    at = log_length(r1)
    red_neighbor(r1, transport={"passive-mode": True, "bind-interface": SOURCE})
    wait_for(logged(r1, at, NOT_BOUND), "r1 did not reject r3's connection")
    wait_for(stays_down(r3, R1), "r1 took r3's connection off its bind interface")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
