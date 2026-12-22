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
    "each SEND row's message carries the record, the living id and the question",
    "by prefix a register has its caller's flags, an unregister none",
    "a request per question, with its holders, across the end of the association",
    "every state by every event, context and result",
    "every sequence of two inputs from every state",
    "each wrong transition breaks a row",
    "the question of an entry, every combination of its facts",
    "a question's prefix is masked",
    "the entries an answer reaches, every kind and color",
    "what an entry does when it asks, every row",
    "the mark after every result of every row",
    "every cancellation of held requests ends once after its sends",
    "every cancellation without holders ends once after its sends",
    "an answer is discarded exactly when its id is nonzero and not living",
    "an event about one request without its question is an error in every state",
    "the commit of an event about one request without its question is refused",
    "a hold past the counter's end and a release without a holder are refused",
]

for case in CASES:
    TestBgpZebraAssoc.okfail(case)
