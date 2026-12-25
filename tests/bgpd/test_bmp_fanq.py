# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bmp_fanq.c, in the order the program prints them.
class TestBmpFanq(frrtest.TestMultiOut):
    program = "./test_bmp_fanq"


CASES = [
    "two sessions read every entry once",
    "an entry changes while a session stands on it",
    "an entry nobody read changes",
    "the tail entry changes while a session stands on it",
    "sessions close mid-queue",
    "a session that comes later starts at the tail",
    "a queue without sessions",
    "two targets with different membership",
    "the size limit with a lagging session",
    "the size limit with every session behind",
    "queued routes against a sync that starts over",
]

for case in CASES:
    TestBmpFanq.okfail("bmp fanq, %s: " % case)
