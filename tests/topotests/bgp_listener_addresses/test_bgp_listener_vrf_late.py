#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A -l address that a VRF gets after its listeners were made, in a model bgpd
from late/. bgpd needs a listener of a VRF instance per -l address, not one
listener: the address that its VRF lacked is bound once it appears.

r1's bgpd listens on -l 192.0.2.1 -l 198.51.100.1. Both are on r1-eth0 in
the default VRF before the daemons start (bgpd exits when one is missing
there, see test_bgp_listener_addresses.py). r1-eth1 is in the VRF red and
has 192.0.2.1 only: red's listener of 192.0.2.1 is made, the bind of
198.51.100.1 fails. red has r3 (198.51.100.3) as its passive neighbor:
the session comes up only through red's listener of 198.51.100.1.

- At the start: red listens on 192.0.2.1 alone, r3 is not up.
- 198.51.100.1 added to r1-eth1: red listens on it, r3 comes up.
- A neighbor added to red asks for red's listeners again: each address
  keeps its one socket.
- bgpd restarted with the address in place: the same listeners and r3 up,
  as reached by the live change.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

TOPOLOGY = "late"
LISTEN = "-l 192.0.2.1 -l 198.51.100.1"
FIRST = "192.0.2.1"
LATE = "198.51.100.1"
SETUP = [
    "ip addr add 192.0.2.1/24 dev r1-eth0",
    "ip addr add 198.51.100.1/24 dev r1-eth0",
    "ip link add red type vrf table 10",
    "ip link set red up",
    "ip link set r1-eth1 master red",
    "ip link set r1-eth1 up",
    "ip addr add 192.0.2.1/24 dev r1-eth1",
]


def setup_module(mod):
    tgen = Topogen({"s1": ("r1",), "s2": ("r1", "r3")}, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, name, "frr.conf")
        if name == "r1":
            for command in SETUP:
                router.cmd_raises(command)
            # startRouter() flushes the addresses of the interfaces unless told not to
            router.net.skip_remove_ips = True
            router.load_frr_config(conf, extra_daemons=[("bgpd", LISTEN + " --model")])
        else:
            router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def wait_for(check, what):
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "{}: {}".format(what, result)


def listeners(router, vrf):
    """The addresses of router's listen sockets of vrf (show bgp listeners:
    name, fd, address), one entry per socket."""
    found = []
    for line in router.vtysh_cmd("show bgp listeners").splitlines():
        words = line.split()
        if len(words) == 3 and words[0] == vrf:
            found.append(words[2])
    return sorted(found)


def listens(router, vrf, want):
    "A check: router's listen sockets of vrf are on the addresses want."

    def check():
        got = listeners(router, vrf)
        return None if got == sorted(want) else "{} listens on {}".format(vrf, got)

    return check


def neighbor(router, address):
    "router's answer about its neighbor address, {} if none."
    reply = json.loads(router.vtysh_cmd("show bgp neighbors {} json".format(address)))
    return reply.get(address, {})


def state(router, address):
    "router's state of its neighbor address."
    return neighbor(router, address).get("bgpState")


def established(router, address, after=0):
    """A check: router's session to address is Established, a session that
    came after the count after of sessions."""

    def check():
        got = neighbor(router, address)
        if got.get("bgpState") != "Established":
            return "{} is {}".format(address, got.get("bgpState"))
        if got.get("connectionsEstablished", 0) <= after:
            return "{}: still the session before".format(address)
        return None

    return check


def test_red_listens_on_the_address_it_has():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    wait_for(listens(r1, "red", [FIRST]), "red's listeners at the start")
    # r3 cannot reach 198.51.100.1 in red yet: not up
    assert state(r3, LATE) != "Established", state(r3, LATE)


def test_the_late_address_is_served():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    r1.cmd_raises("ip addr add 198.51.100.1/24 dev r1-eth1")
    wait_for(listens(r1, "red", [FIRST, LATE]), "red's listener of the late address")
    wait_for(established(r3, LATE), "r3 through red's listener of the late address")


def test_each_address_keeps_one_socket():
    "A neighbor added to red asks for its listeners again: no second socket."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        "/frr-services:services",
        {
            "frr-services:services": {
                "l3vpn": [
                    {
                        "name": "red",
                        "frr-bgp:bgp": {
                            "neighbor": [
                                {"address": "198.51.100.4", "remote-as": "external"}
                            ]
                        },
                    }
                ]
            }
        },
    )
    reply = json.loads(r1.vtysh_cmd("show bgp vrf red neighbors 198.51.100.4 json"))
    assert "198.51.100.4" in reply, reply
    assert listeners(r1, "red") == sorted([FIRST, LATE]), listeners(r1, "red")
    edit_ok(
        r1,
        "delete",
        "/frr-services:services/l3vpn[name='red']/frr-bgp:bgp"
        "/neighbor[address='198.51.100.4']",
    )


def test_a_restart_with_the_address_in_place():
    "bgpd started with both addresses in red: as reached by the live change."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    before = neighbor(r3, LATE).get("connectionsEstablished", 0)
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.startRouterDaemons(["bgpd"])
    wait_for(listens(r1, "red", [FIRST, LATE]), "red's listeners after a restart")
    wait_for(established(r3, LATE, before), "r3 after a restart")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
