# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnFdbBr(frrtest.TestMultiOut):
    program = "./test_evpn_fdb_br"


# the checks of the program, in the order it runs them
CASES = [
    "operation: every found row, wish, hint and fate of each message",
    "operation: something happens between two of its messages",
    "wish: every value of what it is made of",
    "faults: each is found, by the check it is meant for",
]

for case in CASES:
    TestEvpnFdbBr.okfail(case)
