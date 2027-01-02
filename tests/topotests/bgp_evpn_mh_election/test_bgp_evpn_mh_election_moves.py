#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The forwarder of single VLANs moves, by a setting, a VLAN of the port or the SVI
of a bridge domain, on the leaves of election_lab.py. After each step the ports
let out what the RFCs say, and a host has one copy of each broadcast.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edits_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_lab as lab
from election_drivers import SERVICE, Configured
from election_lab import ALL, NONE, ONE, PAIR, TWO, VLANS

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

TENANTS = {"RED": 10, "BLUE": 20}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request)


@pytest.fixture
def driver(tgen):
    "Both leaves with their preferences and nothing else, no route of the peer."
    lab.start(tgen, limit=30)
    driver = Configured(tgen)
    try:
        yield driver
    finally:
        driver.end()


def one_each(tgen, dark=NONE):
    "One broadcast in each VLAN: how often each host has it."
    want = {vlan: 0 if vlan in dark else 1 for vlan in VLANS}
    got = lab.copies(tgen)
    assert got[ONE.host] == want
    assert got[TWO.host] == dict.fromkeys(VLANS, 1)


def test_a_preference_alone(driver):
    "Nothing but a preference changes: the peer has the new one, both ports turn."
    tgen = driver.tgen
    driver.elected("leaf1 forwards")
    driver.elect("leaf1", preference=50)
    driver.elected("leaf2 forwards")
    topotest.expect_within(
        lambda: lab.sent(tgen, "leaf1"),
        lab.own_say("leaf1", preference=50),
        lab.SOON,
        "the route of leaf1",
    )
    one_each(tgen)


def test_a_range_moves_two_evis(driver):
    "A range goes from one EVI to another one: the two change places, no other moves."
    first, second = VLANS[0], VLANS[1]
    for vlan in (first, second):
        driver.lowest((vlan, vlan))
        assert driver.want()[("leaf2", "h1")] == {vlan}
        assert driver.want()[("leaf1", "h1")] == ALL - {vlan}
        driver.elected("the range has %d" % vlan)
        one_each(driver.tgen)


def untag(tgen, vlans, how):
    for name in PAIR:
        for vlan in vlans:
            lab.run(
                tgen.gears[name],
                "bridge vlan add vid %d dev %s%s" % (vlan, ONE.port, how),
            )


def test_untagged_vlans(driver):
    """A VLAN that leaves the port untagged has a forwarder of its own beside the
    tagged ones. Two of them look alike to the port: where the leaves share them,
    neither lets them out, and no host has a frame twice."""
    tgen = driver.tgen
    for name in PAIR:
        driver.elect(name, algorithm="modulo")
    want = driver.want()
    driver.elected("all VLANs are tagged")
    first, second = VLANS[0], VLANS[1]
    for port in (("leaf1", "h1"), ("leaf2", "h1")):
        assert (first in want[port]) != (second in want[port])
    try:
        untag(tgen, [first], " pvid untagged")
        lab.opened(tgen, want, "one is untagged")
        lab.stays(tgen, want, "one is untagged")
        one_each(tgen)
        untag(tgen, [second], " untagged")
        both = frozenset((first, second))
        dark = {
            port: vlans - both if port[1] == ONE.host else vlans
            for port, vlans in want.items()
        }
        lab.opened(tgen, dark, "two are untagged")
        lab.stays(tgen, dark, "two are untagged")
        one_each(tgen, dark=both)
    finally:
        untag(tgen, [first, second], "")
    lab.opened(tgen, want, "all are tagged again")
    one_each(tgen)


def filtering(tgen, on):
    for name in PAIR:
        lab.run(tgen.gears[name], "ip link set br0 type bridge vlan_filtering %d" % on)


def test_vlan_filtering_is_switched(driver):
    """The bridges stop to filter VLANs and begin again. In between the one VXLAN
    device has no VLAN for a VNI, so no EVI is at the ports."""
    tgen = driver.tgen
    for name in PAIR:
        driver.elect(name, algorithm="modulo")
    driver.elected("the bridges filter")

    def evis():
        return [lab.zebra_segment(tgen.gears[name]).get("eviCount") for name in PAIR]

    filtering(tgen, 0)
    try:
        topotest.expect_within(evis, [0, 0], lab.SOON, "the bridges do not filter")
    finally:
        filtering(tgen, 1)
    driver.elected("the bridges filter again")
    one_each(tgen)


def svi(leaf, vlan):
    "The SVI of a VLAN in the kernel's VRF of the tenant RED."
    for name, table in TENANTS.items():
        lab.run(
            leaf,
            "ip link add %s type vrf table %d" % (name, table),
            "ip link set %s up" % name,
        )
    lab.run(
        leaf,
        "bridge vlan add vid %d dev br0 self" % vlan,
        "ip link add svi link br0 type vlan id %d" % vlan,
        "ip link set svi master RED",
        "ip link set svi up",
    )


def test_an_evi_that_does_not_serve(driver):
    """The SVI of one EVI of the standby is in the VRF of another tenant, so the
    EVI does not serve. When the other leaf goes, the standby takes over all but
    this one, and it does when the SVI is where it has to be."""
    tgen, vlan = driver.tgen, VLANS[4]
    leaf = tgen.gears["leaf2"]
    path = SERVICE % vlan
    svi(leaf, vlan)
    vrfs = [
        (
            "merge",
            "/frr-vrf:vrf[name='%s']" % name,
            {"frr-vrf:vrf": [{"name": name, "type": "tenant"}]},
        )
        for name in TENANTS
    ]
    edits_ok(leaf, vrfs + [("merge", path + "/vrf", {"frr-services:vrf": "RED"})])
    try:
        driver.elected("leaf1 forwards")
        lab.run(leaf, "ip link set svi master BLUE")
        topotest.expect_within(
            lambda: lab.zebra_segment(leaf).get("eviCount"),
            len(VLANS) - 1,
            lab.SOON,
            "the EVI does not serve",
        )
        lab.run(tgen.gears["leaf1"], "ip link set %s down" % ONE.port)
        lab.opened(tgen, {("leaf2", "h1"): ALL - {vlan}}, "leaf2 without the EVI")
        lab.stays(tgen, {("leaf2", "h1"): ALL - {vlan}}, "leaf2 without the EVI")
        lab.run(leaf, "ip link set svi master RED")
        lab.opened(tgen, {("leaf2", "h1"): ALL}, "leaf2 with it")
    finally:
        lab.run(tgen.gears["leaf1"], "ip link set %s up" % ONE.port)
        edits_ok(leaf, [("remove", path + "/vrf", None)])
        lab.run(leaf, *("ip link del " + name for name in ("svi", *TENANTS)))
    driver.elected("leaf1 is back", lab.START)
