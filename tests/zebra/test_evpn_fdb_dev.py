# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnFdbDev(frrtest.TestMultiOut):
    program = "./test_evpn_fdb_dev"


# the checks of the program, in the order it runs them
CASES = [
    "operation: the messages of each kind of it are those of the list",
    "operation: every found row, wish, hint and fate of each message",
    "operation: the same where the kernel takes no such row",
    "operation: it has the size it was written for",
    "operation: another writer in it, the next one brings the row there",
    "operation: that walk has the size it was written for",
    "place: the port here, the segment's group or nowhere, each value of what it is made of",
    "claims: two owners, each value of what they know has the row of the list",
    "claims: the order they come in does not matter",
    "claims: without one there is no row",
    "claims: two of one owner, static, then sequence, then address",
    "table: what is due is sent once, in the order it became so, as it is then",
    "table: one key can be sent alone",
    "table: a key that another row waits for is sent if it is due",
    "table: a flood address, a group and a device without a record have no object",
    "table: a row that was withdrawn leaves no object",
    "table: an answer to an operation before the last one changes nothing",
    "table: a failed wish is tried again behind 200 ms, doubled up to 10 s",
    "table: another wish does not wait and starts anew",
    "table: what could not be queued is tried again",
    "table: without a kernel nothing is tried before the next kick",
    "table: an answer behind a change does not say whose row stands",
    "table: a change that waited is sent once",
    "table: what the kernel says of a key, in each state",
    "table: the timer takes the oldest first, a kick does not wait for it",
    "table: the timer sends at most 1,000 a second, each once a pause",
    "table: the rows of a group can be sent in front of its end",
    "table: a kick behind the change ends the row of a MAC that goes",
    "table: a kick for a VNI takes that of this device alone",
    "table: the objects of a device end with its record",
    "table: a stop sends what is due, out and on hold once, then nothing",
    "table: one warning for each errno, the rest is counted",
    "faults: each breaks the sequence that is written down for it",
    "faults: the hint that outlives a refusal takes another writer's row",
    "faults: a claim without a target asks for a row",
    "faults: a kick in front of its change leaves the row of a MAC that went",
    "object: start 0, what holds in every state holds",
    "object: start 0, all sent and answered, the row is right",
    "object: start 0, the walk has its size",
    "object: start 1, what holds in every state holds",
    "object: start 1, all sent and answered, the row is right",
    "object: start 1, the walk has its size",
    "object: start 12, what holds in every state holds",
    "object: start 12, all sent and answered, the row is right",
    "object: start 12, the walk has its size",
]

for case in CASES:
    TestEvpnFdbDev.okfail(case)
