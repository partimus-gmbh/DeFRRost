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
    "two claims, their MACs come behind them",
    "a MAC comes behind its claim, a host dies and a packet is sent",
    "a MAC comes behind its claim, a daemon starts again",
    "two claims, a look that misses the row",
    "a message in front of the result",
    "a message in front of the result, a row grows old and a hold time ends",
    "a message in front of the result, a host dies and a packet is sent",
    "a read in front of the result",
    "two claims, a read in place of a message",
    "a read in place of a message, a message in front of the result",
]
FAULTS = [
    "nobody asks",
    "a silent host is asked",
    "a claim is an answer",
    "a new row is no claim",
    "the answer at the peer ends no claim",
    "any route takes a claim",
    "no route takes a claim",
    "a MAC that comes asks nobody",
    "a MAC that comes is an answer",
    "a look that misses is believed",
    "asked without an end",
    "the row of a read is taken for a message",
    "a read says nothing of a MAC that is known",
]

for start in STARTS:
    for event in EVENTS:
        TestEvpnNeighClaim.okfail("every order: %s, %s" % (start, event))
TestEvpnNeighClaim.okfail("the second question was among it")
for fault in FAULTS:
    TestEvpnNeighClaim.okfail("found: " + fault)
