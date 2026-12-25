# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNhtQuestion(frrtest.TestMultiOut):
    program = "./test_bgp_nht_question"


# the cases of test_bgp_nht_question.c, in the order it runs them
CASES = [
    "a neighbor and a network of one address",
    "a network goes beside a colored next hop",
    "the last entry that asks goes beside a scoped one",
    "a connected route required and no longer",
    "a connected route that a route requires, and a neighbor no longer",
    "two needs of one next hop, with a color and without",
    "a route loses its color",
    "the unspecified address before the first connection",
    "the unspecified address while connected",
    "a route through the unspecified address without the leaf that accepts it",
    "a colored next hop that its interface tracks",
    "one entry, the connection lost and replayed twice",
    "an entry made before zebra knows the VRF",
    "a register that fails at a change of question",
    "an import whose next hop is the unspecified address",
    "an id change with a request that was not sent",
]

for case in CASES:
    TestBgpNhtQuestion.okfail(case)
