#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A host's static row in the bridge outlives the membership of its port in the
VLAN. The kernel does not let anybody change such a row any more, not even to
one that ages, but it deletes it. No daemon runs here.
"""

import json

import pytest
from lib.topogen import Topogen

pytestmark = [pytest.mark.zebra]

MAC = "00:00:5e:00:53:aa"


@pytest.fixture(scope="module", name="r1")
def fixture_r1(request):
    tgen = Topogen(lambda tgen: tgen.add_router("r1"), request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for cmd in (
        "ip link add name sw0 type bridge vlan_filtering 1 vlan_default_pvid 0",
        "ip link add name hp type dummy",
        "ip link set hp master sw0",
        "ip link set sw0 up",
        "ip link set hp up",
        "bridge vlan add vid 11 dev hp",
    ):
        r1.cmd_raises(cmd)
    yield r1
    tgen.stop_topology()


@pytest.fixture(name="row")
def fixture_row(r1):
    "The host's row in VLAN 10."
    r1.cmd_raises("bridge vlan add vid 10 dev hp")
    r1.cmd_raises("bridge fdb replace %s dev hp master static vlan 10" % MAC)
    assert states(r1) == ["static"]


def states(r1):
    rows = json.loads(r1.cmd_raises("bridge -j fdb show dev hp"))
    return [row["state"] for row in rows if row["mac"] == MAC]


def ages(r1):
    "Let the row age, the answer is the exit code."
    cmd = "bridge fdb replace %s dev hp master dynamic vlan 10" % MAC
    return r1.net.cmd_status(cmd, warn=False)[0]


def test_port_in_the_vlan(r1, row):
    "The row can be made one that ages."
    assert ages(r1) == 0
    assert states(r1) == [""]


def test_port_out_of_the_vlan(r1, row):
    "The row stays, nobody can change it, and it can be deleted."
    r1.cmd_raises("bridge vlan del vid 10 dev hp")
    assert states(r1) == ["static"]
    assert ages(r1) != 0
    assert states(r1) == ["static"]
    r1.cmd_raises("bridge fdb del %s dev hp master vlan 10" % MAC)
    assert states(r1) == []
