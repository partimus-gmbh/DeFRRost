# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNeighRow(frrtest.TestMultiOut):
    program = "./test_evpn_neigh_row"


# the checks of the program, in the order it runs them
CASES = [
    "rows: each protocol, mark and state has the owner of the list",
    "tables: each value of what two instances know has the wish of the list",
    "news: each message about a row says what the list has",
    "rows: each one is compared with each wish as the list of rows has it",
    "operation: the messages of each answer are those of the list",
    "operation: every found row, wish and fate of each message",
    "operation: a look that misses a row the kernel has told of",
    "operation: the unread word of a host stays when a write is refused",
    "operation: the unread word of a host stays when a look misses it",
    "operation: what a host writes behind the look stays when the put is refused",
    "operation: another writer in it, the next one brings the row there",
    "object: what is due is sent as it is then",
    "object: a change while one is out is sent once, behind its answer",
    "object: a refused row is tried again behind a pause, whatever the kernel tells",
    "object: the kernel asks a synchronized host, nothing is sent",
    "object: a peer's host is asked once, whoever answers",
    "object: whether a MAC is refused is asked when the operation is sent",
    "object: the row of a host goes with a route that ends before it is written",
    "object: the same behind an operation that is out",
    "object: a leftover stays until the start is over, then it goes",
    "object: a leftover that is wanted stands",
    "object: a row of this zebra goes at once, also in the start",
    "object: a stop takes the leftovers, and no row that stands",
    "object: a lost answer is tried again",
    "object: what could not be queued is tried again and was not sent",
    "object: an answer for an SVI that has ended changes nothing",
    "object: a host the kernel has learned makes no object",
    "object: a MAC that was written is known until the row has it",
    "object: a new one hears a claim in front of its first result",
    "news: each message has the word of the host that the list has",
    "operation: what a host has answered at another place is no answer",
    "news: every order of a host, the peer, the row and a restart",
    "news: every order of a host that comes back with its MAC, the route and the row",
    "news: every order of the same where a peer can call the MAC a static one",
    "news: every order of a host that gets its address behind its MAC",
    "object: every order of the events",
    "the walks have the size they were written for",
]

# each wrong decision is found
FAULTS = [
    "one instance alone is asked",
    "a host goes before a next hop",
    "a next hop without a MAC has the address",
    "the mark of another program is taken for zebra's",
    "a stale row with the mark is taken for a host's",
    "a probe turns a remote entry local",
    "a probe brings an older MAC back",
    "a row nothing is known of is taken for a host's word",
    "a row nothing is known of is taken for a host's word, in every order",
    "a step of a row is taken for a host's word",
    "a step of a row is taken for a host's word, in every order",
    "an answer hides what was told while it was out",
    "a host with a new MAC is not heard",
    "a host with a new MAC is not heard, in every order",
    "a row that is there already is taken for the wished one",
    "each synchronized row is written as one that answers",
    "the mark is not taken off",
    "nobody asks the host of a row that is let go",
    "a peer's word ends the kernel's question",
    "a row is deleted without a look",
    "the row goes if its mark cannot be taken off",
    "a refused put takes a host's row",
    "a lost answer is taken for done",
    "a lost answer is not tried again",
    "one look that misses a row is believed",
    "a host that gets its address late is not asked again",
    "an end that is read in front of the result is forgotten",
    "an answer that zebra does not know of is written as stale",
    "the wish is the one of the kick",
    "a message ends the pause",
    "the state of a synchronized row is compared",
    "a refusal is asked at the kick",
    "a host that was given up is forgotten",
    "a host that was given up is forgotten, in every order",
    "it is forgotten with an answer for what was before",
    "a leftover goes before the start is over",
    "a new wish does not wake what sleeps",
    "what this zebra wrote sleeps in the start",
    "what sleeps is not woken, in every order",
    "the wish is the one of the kick, in every order",
    "the row of a host that is back goes with the route",
    "the row stays the route's while the route stands",
    "a row that is there already is taken for the wished one, a host that comes back",
    "the mark is not taken off, a host that comes back",
    "nobody asks the host of a row that is let go, a host that comes back",
    "the row of a host that has come here is deleted, a host that comes back",
    "a row is deleted without a look, a host that comes back",
    "the row goes if its mark cannot be taken off, a host that comes back",
    "a row that is there already is taken for the wished one, with a static MAC",
    "the mark is not taken off, with a static MAC",
    "the row of a host that has come here is deleted, with a static MAC",
    "a row is deleted without a look, with a static MAC",
    "the row goes if its mark cannot be taken off, with a static MAC",
    "the row of a host that is back goes with the route, with a static MAC",
    "the row stays the route's while the route stands, with a static MAC",
    "a question is taken for the answer",
    "a question is taken for the answer, a host that comes back",
    "a question is taken for the answer, with a static MAC",
    "a peer's static MAC is taken for one that has moved here",
]

for case in CASES:
    TestEvpnNeighRow.okfail(case)
for fault in FAULTS:
    TestEvpnNeighRow.okfail("fault: " + fault)
