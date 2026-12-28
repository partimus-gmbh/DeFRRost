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
    "a read in front of the result",
    "two claims, a read in place of a message",
    "a read in place of a message, a message in front of the result",
    "a MAC goes to another port",
    "a MAC goes to another port, a read in front of the result",
    "a MAC goes to another port, a host dies and a packet is sent",
    "a MAC goes to another port, a row grows old and a hold time ends",
    "a MAC goes to another port, a daemon starts again",
    "a claim and a MAC that goes to another port, a read in place of a message",
    "a MAC goes to another port of a leaf that is alone",
]
# with a host that has the address already these are part of the long walk alone
LONG = [
    "a MAC comes behind its claim, a host dies and a packet is sent",
    "a MAC comes behind its claim, a daemon starts again",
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
    "a read is old news with nothing under way",
    "a row that is old news is noted",
    "a host whose MAC has moved is not asked",
    "a row from another place is an answer",
    "the word of a host that is gone stays",
]

for start in STARTS:
    for event in EVENTS:
        if start == STARTS[0] or event not in LONG:
            TestEvpnNeighClaim.okfail("every order: %s, %s" % (start, event))
TestEvpnNeighClaim.okfail("the second question was among it")
TestEvpnNeighClaim.okfail("the gap: both leaves ask")
TestEvpnNeighClaim.okfail("the gap: the host that is gone has the address")
TestEvpnNeighClaim.okfail("the gap: until the other one speaks again")
TestEvpnNeighClaim.okfail("an answer in front of a write stays one")
TestEvpnNeighClaim.okfail("a silent host stays the peer's, asked once")
TestEvpnNeighClaim.okfail(
    "a host that answers the other leaf stays the peer's, asked once"
)
for fault in FAULTS:
    TestEvpnNeighClaim.okfail("found: " + fault)
TestEvpnNeighClaim.okfail("found: an answer in front of a write grows old")
