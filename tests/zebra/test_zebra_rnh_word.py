# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRnhWord(frrtest.TestMultiOut):
    program = "./test_zebra_rnh_word"


# the cases of test_zebra_rnh_word.c, in the order it runs them
CASES = [
    "every entry has its word",
    "every look has its step",
    "the walk has more than a thousand states",
    "every request of an entry has a result",
    "no other route and not none is told while the kernel has the owner's",
    "a route that is told is in the kernel",
    "with no work left the answer is given and true",
    "fault seen: an entry with the dataplane is passed over",
    "fault seen: an entry that goes is passed over",
    "fault seen: nothing is said of an entry the dataplane refused",
    "fault seen: an entry answers before it is in the kernel",
    "fault seen: the answer owed is forgotten",
    "fault seen: a silent registration stays tracked where it was",
]

for case in CASES:
    TestZebraRnhWord.okfail(case)
