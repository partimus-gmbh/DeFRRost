# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnLease(frrtest.TestMultiOut):
    program = "./test_evpn_lease"


# The lines are matched in the order the program prints them.
for line in (
    "the deadline is never behind the hold time of the last neighbor",
    "it is that hold time when all is acknowledged",
    "the first message on its way counts once it is acknowledged",
    "what was the newest message at one proof counts at the next",
    "a moment without a neighbor is a break",
    "while a neighbor holds this node there is no break",
    "no break while nobody is there",
    "nothing undoes the end of bgpd",
    "the sign says the count and the deadline",
    "a word counts only while a neighbor holds this node",
    "a word from before a gap never counts behind it",
    "a break is told once",
    "a dead writer waits, another one is a break",
    "a session counts when the neighbor has our routes and can be reached",
    "a session is heard when its routes are taken",
    "open: a neighbor holds this node, and it hears one or is open already",
):
    TestEvpnLease.okfail(line)
