# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpZebraAssoc(frrtest.TestMultiOut):
    program = "./test_bgp_zebra_assoc"


# the cases of test_bgp_zebra_assoc.c, in the order it runs them
CASES = [
    "three OPENs give ids 1, 2, 3, the index holds the living ones",
    "each SEND row's message carries the record, the living id and the flags",
    "every state by every event, context and result",
    "every sequence of two inputs from every state",
    "every cancellation history ends once after its sends",
    "an answer is discarded exactly when its id is nonzero and not living",
    "a register or an unregister without a prefix is an error in every state",
    "the commit of a register or an unregister without a prefix is refused",
]

for case in CASES:
    TestBgpZebraAssoc.okfail(case)
