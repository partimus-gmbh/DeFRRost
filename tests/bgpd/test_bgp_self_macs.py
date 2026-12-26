# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpSelfMacs(frrtest.TestMultiOut):
    program = "./test_bgp_self_macs"


CASES = [
    "the first interface with a MAC",
    "the same once more",
    "a second interface with it",
    "the first gets another MAC",
    "the second too: nobody has the first MAC",
    "both get a third one, one by one",
    "two that part: the last to leave takes the MAC with it",
    "one goes with a MAC that nobody heard of: the one it had ends with it",
    "and it comes again",
    "one goes that never came",
    "both go",
    "one comes back",
    "each of many has its MAC",
    "one interface more is found without a walk over the others",
    "it came, changed its MAC and went",
]

for case in CASES:
    TestBgpSelfMacs.okfail(case)
