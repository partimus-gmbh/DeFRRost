# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRnhAsk(frrtest.TestMultiOut):
    program = "./test_zebra_rnh_ask"


# the cases of test_zebra_rnh_ask.c, in the order it runs them
CASES = [
    "the two flags give four questions",
    "48 states, 384 rows, 3072 pairs of events",
    "a register adds its question and an unregister ends its own only",
    "the mark is on the question of a register and gone after an unregister",
    "a register is answered and an unregister is not",
    "a direct answer is given to a repeated register only",
    "the whole prefix is evaluated where one registration per prefix does it",
    "the walk closes with 47 pairs of states",
    "fault seen: an unregister that ends every question",
    "fault seen: a register that replaces the other question",
    "fault seen: a mark that survives an unregister",
    "fault seen: a mark that stays at a known question",
    "fault seen: a register without an answer",
    "fault seen: a direct answer to every known question",
    "fault seen: a whole evaluation at every register",
]

for case in CASES:
    TestZebraRnhAsk.okfail(case)
