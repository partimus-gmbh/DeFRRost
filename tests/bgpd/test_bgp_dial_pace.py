# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpDialPace(frrtest.TestMultiOut):
    program = "./test_bgp_dial_pace"


# the cases of test_bgp_dial_pace.c, in the order it runs them
CASES = [
    "the wait behind each event",
    "when an address that is back is dialled",
    "a dial that was due and was not made does not count",
    "every sequence of six events, connect-retry 5",
    "every sequence of six events, connect-retry 5, without the backoff",
    "every sequence of six events, connect-retry 300",
    "found: a dial for each flap",
    "found: the wait goes on where it was",
    "found: a flap within one round of the loop is not seen",
    "found: a dial that is only due counts as made",
]

for case in CASES:
    TestBgpDialPace.okfail(case)
