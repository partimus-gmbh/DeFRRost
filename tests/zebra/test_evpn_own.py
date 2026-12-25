# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnOwn(frrtest.TestMultiOut):
    program = "./test_evpn_own"


# the checks of the program, in the order it runs them
CASES = [
    "place: a bridge is in each VLAN of itself",
    "place: a port",
    "place: a port of a bridge that zebra has not seen",
    "place: a port of a number that is a VLAN device now",
    "place: a VLAN device that is a port of a bridge that filters",
    "place: a VLAN device on a bridge that filters",
    "place: a VLAN device on a bridge that does not filter",
    "place: a VLAN device on another device",
    "place: a VLAN device on a VLAN device",
    "place: a VLAN device on what zebra has not seen",
    "place: a macvlan on an SVI",
    "place: a macvlan on a bridge",
    "place: a macvlan on another device",
    "place: a macvlan on a VLAN device that is a port",
    "place: a macvlan that is a port",
    "place: a device that is none of these",
    "table: nobody, as long as the bridge is not seen",
    "table: a macvlan above an SVI whose own MAC does not count",
    "table: the device below is gone, and with it the place",
    "table: the device below is there again, the one above has its place",
    "table: another bridge with the number",
    "table: of two the lowest number answers",
    "table: a port answers in the other VLANs too",
    "table: the walk has those in every VLAN first",
    "table: one of two leaves, the other answers",
    "table: a second holder of a key asks nobody",
    "table: a device that names itself as the one below has no place",
    "table: the number below is a macvlan now",
    "table: the VLAN device below is a port now",
    "answer: each delivery, mark and device",
    "model: a message that comes twice asks nobody",
    "model: the first messages in every order",
    "model: every pair of events from every state",
    "model: the notes of a place come once and all",
    "fault: the move of a domain is not noted",
]

for case in CASES:
    TestEvpnOwn.okfail(case)

TestEvpnOwn.onesimple("end.")
