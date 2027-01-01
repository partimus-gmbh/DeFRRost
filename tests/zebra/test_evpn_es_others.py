# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnEsOthers(frrtest.TestMultiOut):
    program = "./test_evpn_es_others"


# the cases of test_evpn_es_others.c, in the order it runs them
CASES = [
    "nobody was heard of yet: the long time from the start on",
    "and behind that the short one",
    "a route that never was there does not go",
    "the first node comes",
    "the same again is nothing new",
    "a word that is held since before has the short time from then on",
    "a later word has the short time",
    "the node goes",
    "a word that is held has the long time from then on",
    "one that begins later has it until then too",
    "or the short time if that is longer",
    "the node is back",
    "the short time counts from when it came",
    "one of two is lost: the long time",
    "the other one goes and is back: the first is lost still",
    "both are there: the short time",
    "who is gone for the long time is forgotten",
    "a long time below the short one: the short one",
]

for case in CASES:
    TestEvpnEsOthers.okfail(case)
