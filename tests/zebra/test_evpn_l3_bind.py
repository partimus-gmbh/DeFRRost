# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnL3Bind(frrtest.TestMultiOut):
    program = "./test_evpn_l3_bind"


# the checks of the program, in the order it runs them
CASES = [
    "place: it serves",
    "place: EVPN is off",
    "place: no tenant",
    "place: the transport is off",
    "place: no device",
    "place: two devices",
    "place: a link in another namespace",
    "place: the device is down",
    "place: no bridge",
    "place: the VLAN is blocked",
    "place: no VLAN",
    "place: a bridge without filtering is the SVI",
    "place: a single device needs filtering",
    "place: no SVI in the VLAN",
    "place: the SVI is down",
    "place: the SVI is in another VRF",
    "place: an SVI that is up goes first",
    "place: one in the tenant's VRF too",
    "place: of two alike the lowest index",
    "place: the MAC-VLAN is up on the SVI and in its VRF, the lowest index",
    "place: every combination of the facts",
    "place: every pair of MAC-VLANs",
    "words: each has a name of its own, up has none",
    "told: the same content again is told on request alone",
    "told: another SVI",
    "told: another MAC of the SVI",
    "told: another anycast MAC",
    "told: the same MAC, now an anycast one",
    "told: another source",
    "told: another VRF ends what was told first",
    "told: a session that was told nothing gets it",
    "told: the end goes once, to the session that was told",
    "moves: the references are given back at the device that is left",
    "moves: the router MACs' rows go with the device, the bridge and the VLAN",
    "moves: what differs is written",
    "moves: the next hops go with the SVI, its VRF and its MAC, and come with up",
    "moves: leftovers are looked for at a device that is new",
    "moves: references are taken when it is up on a single device",
    "moves: a new MAC of the single device brings its neighbors again",
    "moves: the offer goes with up and with the device",
    "model: every sequence of three events",
    "fault: the SVI of the filtering before is kept",
    "fault: who is touched is asked behind the message alone",
    "fault: a new interface with an old index counts as the old one",
    "fault: a new session counts as told",
    "fault: the flag of the anycast MAC is not compared",
    "fault: references are given back behind the bind",
    "fault: the word is taken in front of the endpoint",
    "fault: a loss is told behind a gain",
    "fault: a route enters an instance without a tenant",
    "fault: an SVI that is not the held one ends the instance",
    "fault: the rows at the old place are not looked at",
    "fault: a move empties the tables of routes",
]

for case in CASES:
    TestEvpnL3Bind.okfail(case)

TestEvpnL3Bind.onesimple("end.")
