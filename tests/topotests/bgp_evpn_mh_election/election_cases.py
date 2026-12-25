# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What an operator sets for the election, and which port lets out which VLAN then.
Each case takes a driver (election_drivers.py).
"""

import election_lab as lab
import recorded
from election_drivers import numbers
from election_lab import ALL, NONE, ONE, PAIR, SROS1, TWO, VLANS
from lib.evpn_df_election import AC_DF, HRW, say

ALGORITHMS = (None, "preference", "lowest-preference", "modulo", "hrw")
PAIRS = [(one, other) for one in ALGORITHMS for other in ALGORITHMS]
DIVIDED = ("modulo", "hrw")


def sros(body):
    "A recorded route for Driver.hears()."
    return {"originator": SROS1, "route": lab.recorded_route(body)}


def algorithms(driver, one, other):
    "leaf1 has one algorithm and leaf2 the other: a difference is modulo for both."
    driver.elect("leaf1", algorithm=one)
    driver.elect("leaf2", algorithm=other)
    driver.elected("%s and %s" % (one, other))


def one_of_each(driver, algorithm):
    """One broadcast in each VLAN: each host has it once, and both leaves have
    their part of it at both segments."""
    for name in PAIR:
        for segment in (ONE, TWO):
            driver.elect(name, segment, algorithm)
    want = driver.want()
    assert all(vlans not in (ALL, NONE) for vlans in want.values()), want
    driver.elected("both segments with %s" % algorithm)
    got = lab.copies(driver.tgen)
    assert got == {segment.host: dict.fromkeys(VLANS, 1) for segment in (ONE, TWO)}


def preference_has_no_effect(driver, algorithm):
    "With an algorithm that divides the VLANs the preferences can be exchanged."
    for name in PAIR:
        driver.elect(name, algorithm=algorithm)
    before = driver.want()
    driver.elected("the preferences as they were")
    driver.elect("leaf1", algorithm=algorithm, preference=1)
    driver.elect("leaf2", algorithm=algorithm, preference=65535)
    assert driver.want() == before
    lab.stays(driver.tgen, before, "the preferences are exchanged")


def ranges(driver, *those):
    "In a range the lowest preference forwards, and outside of them the highest."
    driver.lowest(*those)
    count = sum(last - first + 1 for first, last in those)
    assert len(driver.want()[("leaf2", "h1")]) == count
    driver.elected("the ranges %s" % (those,))
    driver.lowest()
    driver.elected("no range any more")


def ranges_and_fallback(driver):
    "A member with modulo joins and leaves: the ranges are without effect meanwhile."
    those = ((101, 105), (111, 112))
    driver.lowest(*those)
    driver.elected("the ranges")
    before = driver.want()
    driver.hears(sros(recorded.MODULO), *lab.said(recorded.MODULO))
    plain = lab.elected(driver.members(ONE))
    assert {key: driver.want()[key] for key in plain} == plain != before
    driver.elected("modulo of three")
    driver.hears(None)
    driver.elected("the ranges again")
    assert driver.want() == before


def evi(driver, algorithm):
    "V is the number that is set, at one leaf, at both and at both another one."
    for name in PAIR:
        driver.elect(name, algorithm=algorithm)
    driver.elected("V is the VLAN ID")
    unset = driver.want()
    # no VLAN keeps its parity
    driver.number("leaf1", numbers(1000))
    driver.elected("set at leaf1 alone")
    driver.number("leaf2", numbers(1000))
    driver.elected("set at both")
    assert driver.want() != unset
    driver.number("leaf2", numbers(16777190))
    driver.elected("two numbers")
    for name in PAIR:
        driver.number(name, {})
    driver.elected("V is the VLAN ID again")
    assert driver.want() == unset


def evi_and_ranges(driver):
    "A range is about the number that is set, not about the VLAN ID."
    for name in PAIR:
        driver.number(name, numbers(1000))
    driver.lowest((101, 120))
    assert driver.want()[("leaf1", "h1")] == ALL
    driver.elected("the range has VLAN IDs")
    driver.lowest((1000, 1004))
    assert driver.want()[("leaf2", "h1")] == set(VLANS[:5])
    driver.elected("the range has the numbers of five")


def with_an_sros(driver):
    "All say modulo, and the numbers are the EVIs of the SR OS: three members."
    for name in PAIR:
        driver.elect(name, algorithm="modulo")
        driver.number(name, {vlan: vlan + 99 for vlan in VLANS})
    driver.hears(sros(recorded.MODULO), *lab.said(recorded.MODULO))
    driver.elected("modulo of three")
    driver.hears(sros(recorded.MODULO_NO_AC_DF))
    driver.elected("modulo of three, one without a community")
    driver.hears(None)
    driver.elected("the SR OS has gone")


def a_peer_with_hrw(driver):
    "Highest random weight of three members, one of them scripted."
    for name in PAIR:
        driver.elect(name, algorithm="hrw")
    before = driver.want()
    driver.elected("two members")
    community = say(HRW, AC_DF)
    route = {"originator": SROS1, "route": lab.scripted_route(SROS1, community)}
    driver.hears(route, community)
    after = driver.want()
    # the new member takes its own VLANs and no other one moves
    assert all(after[key] <= vlans for key, vlans in before.items())
    driver.elected("three members")
    driver.hears(None)
    driver.elected("two members again")
