# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNeighClaim(frrtest.TestMultiOut):
    program = "./test_evpn_neigh_claim"


STARTS = ["nobody has it", "both leaves hear a host", "one leaf hears a host"]
EVENTS = [
    "two claims",
    "a host dies and a packet is sent",
    "a row grows old and a hold time ends",
    "a daemon starts again",
    "a port goes",
]
FAULTS = [
    "nobody asks",
    "a silent host is asked",
    "a claim is an answer",
    "a new row is no claim",
    "the answer at the peer ends no claim",
    "any route takes a claim",
    "no route takes a claim",
]

for start in STARTS:
    for event in EVENTS:
        TestEvpnNeighClaim.okfail("every order: %s, %s" % (start, event))
for fault in FAULTS:
    TestEvpnNeighClaim.okfail("found: " + fault)
