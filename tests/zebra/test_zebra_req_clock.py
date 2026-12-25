# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraReqClock(frrtest.TestMultiOut):
    program = "./test_zebra_req_clock"


# the checks of the program, in the order it runs them
CASES = [
    "every event in every state",
    "a request begins anew",
    "every order of seven events",
    "fault: the time in the queue counts",
    "fault: a late request ends",
    "fault: that it is late is said again",
    "fault: a late answer does not count",
    "fault: the answer to an older request counts",
    "fault: a message from before the kernel had it contradicts",
    "fault: a contradicted answer is done",
    "fault: one that was dropped is waited for",
    "fault: one in the queue is not looked at again",
    "unsent track: in the queue",
    "unsent track: dropped",
    "unsent track: left",
    "unsent track: the requester left first",
    "track: in the queue",
    "track: sent",
    "track: the first message counts",
    "track: dropped",
    "track: left",
    "track: the requester left first",
    "track: not taken back",
    "track: taken back",
    "track: taken back, none is left",
    "track: none is not taken back",
    "track: none is in the queue",
    "track: none is carried",
    "track: written by another pthread",
]

for case in CASES:
    TestZebraReqClock.okfail(case)
