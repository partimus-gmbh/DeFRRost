# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnFdbGwRow(frrtest.TestMultiOut):
    program = "./test_evpn_fdb_gw_row"


# the checks of the program, in the order it runs them
CASES = [
    "operation: every row, word, wish and answer",
    "row: every order of words, routes, answers and messages",
    "row: long orders",
    "row: a word that changes is next, with 100,000 rows due",
    "faults: each is found",
]

for case in CASES:
    TestEvpnFdbGwRow.okfail(case)
