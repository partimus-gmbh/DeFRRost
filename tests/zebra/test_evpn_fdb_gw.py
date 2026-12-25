# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnFdbGw(frrtest.TestMultiOut):
    program = "./test_evpn_fdb_gw"


# the checks of the program, in the order it runs them
CASES = [
    "record: every state and event has a rule, and every rule counts",
    "record: since when a word is asked, and the errno of a refusal",
    "record: since when the kernel has a request for it",
    "record: every order of words, passes, answers and messages",
    "faults: each is found",
]

for case in CASES:
    TestEvpnFdbGw.okfail(case)
