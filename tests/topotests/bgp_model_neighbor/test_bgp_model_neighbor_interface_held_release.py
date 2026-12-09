#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An address an interface neighbor holds is given back when that neighbor
goes, to another interface neighbor that waits for it.

r1 (bgpd --model) has 10.0.0.0/31 on r1-eth1 and, added here, on r1-eth0
too: an interface neighbor on either derives 10.0.0.1. The interface
neighbor r1-eth1 comes first and talks to r2 (classic, neighbor 10.0.0.0
by remote-as external). The interface neighbor r1-eth0 then derives the
address the first holds and waits without one.

- A second /31 on r1-eth0, 10.0.1.0/31, after the first: r1-eth0's
  neighbor still derives the held 10.0.0.1 first and waits. The first
  /31 removed from r1-eth0: it derives 10.0.1.1, which nobody holds. Put
  back as it was (the first /31 again, the second removed): it waits.
- r1-eth1's interface neighbor removed, r1-eth0 left alone (no interface
  event): r1-eth0's neighbor derives 10.0.0.1, as it would starting with
  the configuration that remains.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import R1_V4, R2_V4, start_two_links, waits_held
from neighbor_lib import (
    INSTANCE,
    backend,
    classic,
    commit,
    established,
    loads_ok,
    neighbor,
    remove,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

HOLDER = "r1-eth1"
WAITER = "r1-eth0"
# a second /31 of the waiting interface, and the address it derives
SECOND = "10.0.1.0/31"
SECOND_PEER = "10.0.1.1"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def interface_neighbor(name):
    "An entry of interface-neighbor on name toward r2's AS."
    return {"interface": name, "remote-as": 65002}


def address_is(router, name, want):
    "A check: router's interface neighbor name has the derived address want."

    def check():
        got = neighbor(router, name)
        if not got:
            return "%s has no neighbor %s" % (router.name, name)
        addr = got.get("bgpNeighborAddr")
        return (
            None if addr == want else "%s has address %s, not %s" % (name, addr, want)
        )

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_second_interface_neighbor_waits(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip address add %s/31 dev %s" % (R1_V4, WAITER))
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as external\n"
        " neighbor %s timers connect 1\n" % (R1_V4, R1_V4),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["interface-neighbor"] = [interface_neighbor(HOLDER)]
    commit(r1, tree)
    wait_for(established(r1, HOLDER), "the first interface neighbor", count=90)
    commit(r1, {"interface-neighbor": [interface_neighbor(WAITER)]})
    wait_for(waits_held(r1, WAITER, reason=False), "the second one does not wait")
    wait_for(established(r1, HOLDER), "the first interface neighbor went")


def test_an_address_removed_gives_the_next_candidate(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip address add %s dev %s" % (SECOND, WAITER))
    wait_for(waits_held(r1, WAITER, reason=False), "the second /31 came first")
    r1.cmd_raises("ip address del %s/31 dev %s" % (R1_V4, WAITER))
    wait_for(address_is(r1, WAITER, SECOND_PEER), "the waiter took no free address")
    r1.cmd_raises("ip address add %s/31 dev %s" % (R1_V4, WAITER))
    r1.cmd_raises("ip address del %s dev %s" % (SECOND, WAITER))
    wait_for(waits_held(r1, WAITER, reason=False), "the waiter does not wait again")
    wait_for(established(r1, HOLDER), "the first interface neighbor went")


def test_the_holder_removed_gives_the_address(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    remove(r1, "/interface-neighbor[interface='%s']" % HOLDER)
    wait_for(address_is(r1, WAITER, R2_V4), "the waiting neighbor got no address")
