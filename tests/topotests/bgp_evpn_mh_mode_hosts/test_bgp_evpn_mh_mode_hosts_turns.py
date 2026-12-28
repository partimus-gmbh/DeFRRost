#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A VLAN with many hosts closes and they end in turns. In the middle of that the VLAN
leaves the port, or the segment, the instance or zebra itself ends.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import hosts_cases as cases
from downstream import ES_PORT, run
from hosts_drivers import Configured, batch_file
from hosts_lab import rows, shown
from lib.mgmt_edit import SERVICES, edits_ok
from mode_cases import end_daemons, start_daemons
from mode_lab import lab, no_segment, sessions, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


COUNT = 40000
MANY = [
    (10, "00:00:5e:%02x:%02x:%02x" % (3 + (n >> 16), n >> 8 & 255, n & 255))
    for n in range(COUNT)
]
INSTANCE = SERVICES + "/vpls[name='bd10']"
BD10 = {
    "frr-services:vpls": [
        {
            "name": "bd10",
            "vrf": "RED",
            "domain": [{"name": "dc", "evpn": {"vni": 10}}],
        }
    ]
}


@pytest.fixture(name="ending")
def fixture_ending(tgen):
    "The hosts of VLAN 10 end at leaf1, and most of them are still there."
    leaf1 = tgen.gears["leaf1"]
    driver = Configured(tgen)
    for name in ("leaf1", "leaf2", "leaf3"):
        for what in ("zebra evpn mh es", "zebra evpn mh mac", "bgp evpn mh route"):
            tgen.gears[name].vtysh_cmd("no debug " + what)
        tgen.gears[name].vtysh_cmd("no debug bgp zebra")
        run(tgen.gears[name], "ip link set br0 type bridge ageing_time 100000")
    cases.start(tgen, driver, "single-active")
    leaf1.cmd_raises("bridge -batch " + batch_file(leaf1, "replace", MANY))
    within(
        120,
        lambda: None if in_zebra(leaf1) >= COUNT else "zebra has %d" % in_zebra(leaf1),
        "zebra has the hosts",
        wait=1,
    )
    driver.lowest(10)
    within(
        20,
        lambda: None if shown(leaf1, 10) == "ending" else shown(leaf1, 10),
        "the hosts end",
        wait=0.02,
    )
    yield leaf1
    for name in ("leaf1", "leaf2"):
        run(
            tgen.gears[name], "bridge fdb flush dev %s vlan 10 master dynamic" % ES_PORT
        )
    cases.clean_up(tgen, driver)


def in_zebra(leaf):
    out = leaf.vtysh_cmd("show evpn vni 10 json", isjson=True)
    return (out or {}).get("numMacs", 0)


def none_left(leaf):
    left = len(rows(leaf, vlan=10)), in_zebra(leaf)
    return None if left[0] == 0 and left[1] < 100 else "%d rows, %d MACs" % left


def test_the_vlan_leaves(tgen, ending):
    run(ending, "bridge vlan del vid 10 dev %s" % ES_PORT)
    within(30, lambda: none_left(ending), "nothing is left")
    within(10, lambda: shown(ending, 10), "zebra has no such VLAN at the port")
    run(ending, "bridge vlan add vid 10 dev %s" % ES_PORT)
    within(30, lambda: closed_again(ending), "the VLAN is back, and closed")


def closed_again(leaf):
    state = shown(leaf, 10)
    return None if state == "gone" else "hosts are %s" % state


def test_the_segment_goes(tgen, ending):
    no_segment(ending)
    within(30, lambda: none_left(ending), "nothing is left")
    within(10, lambda: shown(ending, 10), "zebra has no such VLAN at the port")


def test_the_instance_goes(tgen, ending):
    edits_ok(ending, [("remove", INSTANCE, None)])
    within(30, lambda: None if in_zebra(ending) == 0 else "MACs", "no MAC is left")
    edits_ok(ending, [("replace", INSTANCE, BD10)])
    within(60, lambda: closed_again(ending), "the instance is back, its VLAN closed")
    within(30, lambda: none_left(ending), "nothing is left")


def test_zebra_ends(tgen, ending):
    "The next zebra finds the rows that are left, and they make no host."
    end_daemons(tgen, "leaf1", ["zebra"])
    left = len(rows(ending, vlan=10))
    start_daemons(tgen, "leaf1", ["zebra"])
    within(60, sessions(tgen, "leaf1"), "leaf1 is back")
    within(60, lambda: none_left(ending), "nothing is left of %d rows" % left)
    within(60, lambda: closed_again(ending), "the VLAN is closed")
