# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnHandoverStep(frrtest.TestMultiOut):
    program = "./test_evpn_handover_step"


# The lines are matched in the order the program prints them.
for line in (
    "every state and all facts, and a second step behind each",
    "planted: a report for another word counts",
    "planted: a member that went is not waited for",
    "planted: a member that is open is not waited for",
    "planted: a member that asks is not waited for",
    "planted: no wait behind its own routes",
    "planted: it opens though it may not",
    "planted: zebra forgot the word and nobody says it anew",
    "planted: a word has the number of the one before",
    "planted: it answers before it is seen closed",
    "planted: it closes and tells nobody",
    "planted: it opens beside another number that elects",
    "another number: no question and no answer names the old one",
    "another number: what was seen of the port stands",
    "the first route waits for the first report, 3 s at most",
    'it goes with the report and says "closed"',
    "one that asks for 10 s does so for long, and no other one",
):
    TestEvpnHandoverStep.okfail(line)
