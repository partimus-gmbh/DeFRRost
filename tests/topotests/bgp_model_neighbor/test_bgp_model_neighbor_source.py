#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The source of the model's neighbors: the choice
transport/source-address or source-interface resolves as one unit from
the nearest layer that sets either, and one call of the new arm's setter
drops the old arm.

r1 has two more addresses: 192.0.2.11 on r1-eth0 and 10.0.0.1 on the
dummy interface src0. r2 (classic) knows r1 only by these two, as two
passive neighbors, so a session comes up only on the connection r1 opens
from the source it resolves, and r2 shows which one:

- source-address 192.0.2.11: r2's neighbor 192.0.2.11 is Established;
- source-interface src0: r2's neighbor 10.0.0.1 is Established.

A move from one source to another tells the old session once (Cease,
configuration change). A neighbor's own arm takes the place of its
group's other arm, and removing it brings the group's back. Removing the
neighbor's arm where the group has the same leaves the session alone.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    R2,
    backend,
    classic,
    commit,
    established,
    loads_ok,
    neighbor,
    notifications,
    remove,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# r1's sources and the neighbor of r2 that each one reaches
BY_ADDRESS = "192.0.2.11"
BY_INTERFACE = "10.0.0.1"
INTERFACE = "src0"

NEIGHBOR = "/neighbor[address='%s']" % R2
GROUP = "/peer-group[name='G']"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def up_by(r2, source, other, notes=None):
    """A check: r2's neighbor source is Established and other is not, and
    other received notes NOTIFICATIONs (None: any number)."""

    def check():
        if neighbor(r2, source).get("bgpState") != "Established":
            return "r2's neighbor %s is %s" % (
                source,
                neighbor(r2, source).get("bgpState"),
            )
        if neighbor(r2, other).get("bgpState") == "Established":
            return "r2's neighbor %s is still Established" % other
        if notes is not None and notifications(r2, other) != notes:
            return "r2's neighbor %s received %s NOTIFICATIONs, not %s" % (
                other,
                notifications(r2, other),
                notes,
            )
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_address_of_the_neighbor_over_the_group_interface(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip address add %s/24 dev r1-eth0" % BY_ADDRESS)
    r1.cmd_raises("ip link add %s type dummy" % INTERFACE)
    r1.cmd_raises("ip address add %s/32 dev %s" % (BY_INTERFACE, INTERFACE))
    r1.cmd_raises("ip link set %s up" % INTERFACE)
    r2.cmd_raises("ip route add %s/32 via 192.0.2.1" % BY_INTERFACE)
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s passive\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s passive\n"
        " neighbor %s disable-connected-check\n"
        % (BY_ADDRESS, BY_ADDRESS, BY_INTERFACE, BY_INTERFACE, BY_INTERFACE),
    )
    tree = dict(INSTANCE)
    tree["peer-group"] = [
        {
            "name": "G",
            "remote-as": 65002,
            "timers": {"connect-retry": 1},
            "transport": {"source-interface": INTERFACE},
        }
    ]
    tree["neighbor"] = [
        {"address": R2, "peer-group": "G", "transport": {"source-address": BY_ADDRESS}}
    ]
    commit(r1, tree)
    wait_for(up_by(r2, BY_ADDRESS, BY_INTERFACE), "r1 did not connect from its address")


def test_the_group_interface_after_the_address(tgen):
    "The neighbor's address goes: G's interface, the old session told once."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    notes = notifications(r2, BY_ADDRESS)
    remove(r1, NEIGHBOR + "/transport/source-address")
    wait_for(up_by(r2, BY_INTERFACE, BY_ADDRESS, notes + 1), "no move to the interface")


def test_the_address_after_the_group_interface(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    notes = notifications(r2, BY_INTERFACE)
    commit(
        r1, {"neighbor": [{"address": R2, "transport": {"source-address": BY_ADDRESS}}]}
    )
    wait_for(up_by(r2, BY_ADDRESS, BY_INTERFACE, notes + 1), "no move to the address")


def test_the_interface_of_the_neighbor_after_its_address(tgen):
    "One layer, one arm to the other: the interface's setter drops the address."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    notes = notifications(r2, BY_ADDRESS)
    commit(
        r1,
        {"neighbor": [{"address": R2, "transport": {"source-interface": INTERFACE}}]},
    )
    wait_for(up_by(r2, BY_INTERFACE, BY_ADDRESS, notes + 1), "no move to the interface")


def test_the_same_source_from_the_group_keeps_the_session(tgen):
    "The neighbor's interface goes, G has the same: nothing is called."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, BY_INTERFACE)
    remove(r1, NEIGHBOR + "/transport/source-interface")
    wait_for(stays_up(r2, BY_INTERFACE, before), "the same source reset the session")


def test_no_source_tells_the_session(tgen):
    """G's source goes: r1 connects from 192.0.2.1, which r2 does not know.
    The session from src0 is told once and stays down."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    notes = notifications(r2, BY_INTERFACE)
    remove(r1, GROUP + "/transport/source-interface")

    def check():
        got = neighbor(r2, BY_INTERFACE)
        if notifications(r2, BY_INTERFACE) != notes + 1:
            return "r2's neighbor %s received %s NOTIFICATIONs, %s before" % (
                BY_INTERFACE,
                notifications(r2, BY_INTERFACE),
                notes,
            )
        if got.get("bgpState") == "Established":
            return "r2's neighbor %s is still Established" % BY_INTERFACE
        return None

    wait_for(check, "the session from src0 was not told")
    assert neighbor(r2, BY_ADDRESS).get("bgpState") != "Established"
    assert established(r1, R2)() is not None
