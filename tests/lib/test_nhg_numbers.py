# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNhgNumbers(frrtest.TestMultiOut):
    program = "./test_nhg_numbers"


TestNhgNumbers.okfail("the window of each set of held numbers")
TestNhgNumbers.okfail("each event in each state of a small window")
TestNhgNumbers.okfail("no number before a window")
TestNhgNumbers.okfail("the first window counts")
TestNhgNumbers.okfail("nothing is left")
TestNhgNumbers.okfail("a window of a real size")
TestNhgNumbers.okfail("each order of what happens")
TestNhgNumbers.okfail("each event happened")
for fault in (
    "the lowest free number",
    "each answer is taken",
    "none is taken for a window",
    "no rest for a number",
    "the queue is not held",
    "a close keeps the holds",
    "an add behind the end holds",
    "a close takes all holds",
    "words behind a newer hello",
    "words behind the end of a newer session",
    "a group ends under a waiting route",
):
    TestNhgNumbers.okfail("found: " + fault)
TestNhgNumbers.exit_cleanly()
