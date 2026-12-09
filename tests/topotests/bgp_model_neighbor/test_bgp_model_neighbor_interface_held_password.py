#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The address rule with a password: an address neighbor of the
model claims the derived address of an interface neighbor that has a
password. r1 (bgpd --model) on r1-eth1 (10.0.0.0/31) has the interface
neighbor r1-eth1 with the key "ifkey", which derives r2's address
10.0.0.1. r2 (classic) has one neighbor, 10.0.0.0, and changes its key to
what the neighbor of r1 that talks to it has. Which of r1's two neighbors
talks to r2 shows at r1 (interface_lib.holds()).

The promise: the key at 10.0.0.1 belongs to the neighbor that holds the
address. The claim removes the interface neighbor's key there
(peer_address_claim(), bgpd/bgpd.c), and the interface neighbor's later
installs leave the address neighbor's key alone (bgp_md5_key_held(),
bgpd/bgp_network.c); when the address neighbor goes, the interface
neighbor derives the address again and installs its key.

- the interface neighbor with r2's same key: up;
- the address neighbor without a key claims the address: r2 is told once;
  r2's signed segments arrive at r1 without a key there
  (TcpExtTCPMD5Unexpected grows), r2 without a key comes up with the
  address neighbor;
- the address neighbor removed: r2 is told "peer de-configured"; r2 with
  the interface neighbor's key comes up with the interface neighbor;
- the address neighbor with its own key "addrkey": r2 is told once, r2's
  segments with "ifkey" fail r1's key (TcpExtTCPMD5Failure grows), r2
  with "addrkey" comes up with the address neighbor;
- removed again: r2 with "ifkey" comes up with the interface neighbor;
- r1's bgpd logs no setter of the model that refused.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import (
    CONFIG_CHANGE,
    DECONFIGURED,
    R1_V4,
    R2_V4,
    back_up,
    counter_grows,
    holds,
    setters_refused,
    start_two_links,
    tcp_ext,
    told,
    waits_held,
)
from neighbor_lib import (
    INSTANCE,
    backend,
    classic,
    commit,
    established,
    loads_ok,
    not_established,
    remove,
    session,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_IF = "r1-eth1"
ADDRESS = "/neighbor[address='%s']" % R2_V4


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def r2_password(r2, password):
    "r2's key toward 10.0.0.0, None: none."
    if password is None:
        classic(r2, "router bgp 65002\n no neighbor %s password\n" % R1_V4)
    else:
        classic(r2, "router bgp 65002\n neighbor %s password %s\n" % (R1_V4, password))


def address_neighbor(password=None):
    "r1's address neighbor 10.0.0.1, with password or none."
    entry = {"address": R2_V4, "remote-as": 65002}
    if password:
        entry["tcp-md5-password"] = password
    return {"neighbor": [entry]}


def kept_out(r1, r2, counter, since):
    """r2's session stays down while r1's kernel counts r2's segments in
    counter."""
    wait_for(
        counter_grows(r1, counter, since), "r1's kernel does not drop r2's segments"
    )
    wait_for(not_established(r2, R1_V4), "r2 is up")


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_interface_neighbor_with_r2_s_key(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n"
        " neighbor %s password ifkey\n" % (R1_V4, R1_V4, R1_V4),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["interface-neighbor"] = [
        {"interface": R1_IF, "remote-as": 65002, "tcp-md5-password": "ifkey"}
    ]
    commit(r1, tree)
    wait_for(established(r2, R1_V4), "r2's session never came up", count=90)
    wait_for(holds(r1, R1_IF, R2_V4, True), "the interface neighbor never came up")


def test_the_address_neighbor_without_a_key_claims_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    unexpected = tcp_ext(r1, "TCPMD5Unexpected")
    commit(r1, address_neighbor())
    wait_for(told(r2, R1_V4, before, CONFIG_CHANGE), "r2 was not told once")
    kept_out(r1, r2, "TCPMD5Unexpected", unexpected)
    r2_password(r2, None)
    wait_for(back_up(r2, R1_V4, before), "r2 did not come up without a key", count=90)
    wait_for(holds(r1, R1_IF, R2_V4, False), "r2 does not talk to the address neighbor")
    wait_for(waits_held(r1, R1_IF), "the interface neighbor does not wait")


def test_the_address_neighbor_goes_the_interface_key_comes_back(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    remove(r1, ADDRESS)
    wait_for(told(r2, R1_V4, before, DECONFIGURED), "r2 was not told the removal")
    r2_password(r2, "ifkey")
    wait_for(back_up(r2, R1_V4, before), "r2 did not come up with ifkey", count=90)
    wait_for(
        holds(r1, R1_IF, R2_V4, True), "r2 does not talk to the interface neighbor"
    )


def test_the_address_neighbor_with_its_own_key_claims_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    failures = tcp_ext(r1, "TCPMD5Failure")
    commit(r1, address_neighbor("addrkey"))
    wait_for(told(r2, R1_V4, before, CONFIG_CHANGE), "r2 was not told once")
    kept_out(r1, r2, "TCPMD5Failure", failures)
    r2_password(r2, "addrkey")
    wait_for(back_up(r2, R1_V4, before), "r2 did not come up with addrkey", count=90)
    wait_for(holds(r1, R1_IF, R2_V4, False), "r2 does not talk to the address neighbor")
    wait_for(waits_held(r1, R1_IF), "the interface neighbor does not wait")


def test_an_unrelated_commit_leaves_the_address_neighbor_s_key(tgen):
    """The interface neighbor's key is not installed (md5_installed false):
    the commit tries its install, which must not touch the key at the held
    address."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    commit(r1, {"update-group-coalesce-time": 1100})
    r2.vtysh_cmd("clear bgp %s" % R1_V4)
    wait_for(back_up(r2, R1_V4, before), "r2 did not come back with addrkey", count=90)
    wait_for(holds(r1, R1_IF, R2_V4, False), "r2 does not talk to the address neighbor")


def test_removed_again_the_interface_key_comes_back(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    remove(r1, ADDRESS)
    wait_for(told(r2, R1_V4, before, DECONFIGURED), "r2 was not told the removal")
    r2_password(r2, "ifkey")
    wait_for(back_up(r2, R1_V4, before), "r2 did not come up with ifkey", count=90)
    wait_for(
        holds(r1, R1_IF, R2_V4, True), "r2 does not talk to the interface neighbor"
    )


def test_no_setter_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    lines = setters_refused(tgen.gears["r1"])
    assert lines == [], lines
