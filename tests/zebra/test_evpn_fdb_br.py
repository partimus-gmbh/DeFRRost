# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnFdbBr(frrtest.TestMultiOut):
    program = "./test_evpn_fdb_br"


# the checks of the program, in the order it runs them
CASES = [
    "operation: every found row, wish, hint and fate of each message",
    "operation: something happens between two of its messages",
    "a mark that changes in the moment of a switch, and two switches more",
    "a static row that a write without a VLAN moved to the VXLAN port",
    "operation: one without a VLAN meets those of its MAC in every VLAN",
    "table: one operation of a key, a port to unlearn and a read behind it",
    "table: a refusal is told once and tried again",
    "table: a wished row keeps its object, nobody is asked for a router MAC",
    "table: the end of a host and of an object",
    "table: asleep, and the stop",
    "table: the bridge ends, and what was told is taken back",
    "table: a port to unlearn goes with its stay, and with a skipped message",
    "table: the rows that have to go from a port are counted",
    "table: and they end with the port's stay and with the bridge",
    "table: the group goes over to the key that tells of the device's row",
    "table: what a key without a VLAN has told is taken back once",
    "table: a key that did not tell last leaves the device's row",
    "table: who told last takes the device's row back",
    "table: the bridge ends, and nobody speaks or holds any more",
    "table: an answer behind a change does not say whose row stands",
    "table: what the kernel says of a key, in each state",
    "wish: every value of what it is made of",
    "message: every one, operation that is out and place of the MAC",
    "words: three wishes in any order, a FIB has the last one",
    "ends: a host that is gone and one that is silent",
    "orders: each that is written down",
    "faults: each is found, by the check it is meant for",
    "all: three segments, a host and a flush",
    "all: a port that goes down or leaves the bridge",
    "all: a segment without its port, and without a group",
    "all: a gateway and the stop",
    "all: the MAC of a router, a sticky one and the stop",
    "all: answers that do not come",
    "all: bgpd is away, a VNI without a VLAN, a restart",
    "all: an instance that serves again, and a read that is refused",
    "all: the same while an operation waits for its next try",
    "all: filtering, a refresh and the stop",
]

for case in CASES:
    TestEvpnFdbBr.okfail(case)
