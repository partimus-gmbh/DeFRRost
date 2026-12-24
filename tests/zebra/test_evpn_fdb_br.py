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
    "operation: one without a VLAN meets those of its MAC in every VLAN",
    "wish: every value of what it is made of",
    "message: every one, operation that is out and place of the MAC",
    "words: three wishes in any order, a FIB has the last one",
    "orders: each that is written down",
    "faults: each is found, by the check it is meant for",
    "all: three segments, a host and a flush",
    "all: a port that goes down or leaves the bridge",
    "all: a gateway and the stop",
    "all: the MAC of a router, a sticky one and the stop",
    "all: answers that do not come",
    "all: bgpd is away, a VNI without a VLAN, a restart",
    "all: filtering, a refresh and the stop",
]

for case in CASES:
    TestEvpnFdbBr.okfail(case)
