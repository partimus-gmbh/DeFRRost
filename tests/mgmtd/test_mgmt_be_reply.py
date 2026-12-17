# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtBeReply(frrtest.TestMultiOut):
    program = "./test_mgmt_be_reply"


# The checks and sequences of test_mgmt_be_reply.c, in the order the
# program prints them.
CHECKS = [
    "a reply sent as the protocol says is taken or dropped, never reset",
    "each reply read gets the verdict of what mgmtd can know",
    "a reply the backend could not have sent gets that verdict too",
    "an ended commit whose transaction lingers gets the same verdict",
    "mgmtd remembers exactly the ended commits not yet acknowledged",
    "the acknowledged count stays within what is remembered",
    "the backend never holds two configuration transactions",
]

SEQUENCES = [
    "another backend's refusal crosses the reply",
    "the backend answers, then takes the end",
    "the end drops a held request",
    "two commits end before the backend answers",
    "the backend's own refusal",
    "a new connection after an end",
    "answers that do not fit the phase",
    "an apply answer while another backend applies",
]

BOUNDS = [
    "below it, every end is remembered",
    "at it, every end is remembered",
    "one past it, the connection is closed",
    "the list is empty after the close",
    "an end that needs no answer is not remembered",
    "acknowledged ends make room in order",
]

for check in CHECKS:
    TestMgmtBeReply.okfail("walk, %s: " % check)
for seq in SEQUENCES:
    TestMgmtBeReply.okfail("sequence %s: " % seq)
for bound in BOUNDS:
    TestMgmtBeReply.okfail("bound, %s: " % bound)
