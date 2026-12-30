# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEngineCompare(frrtest.TestMultiOut):
    program = "./test_engine_compare"


# The checks of test_engine_compare.c, in the order the program prints them.
CHECKS = [
    "the answer is that of libyang over copies, for every pair",
    "a comparison of two that are the same copies nothing",
    "a value or an entry that differs is found without the whole difference",
    "the trees taken over are those of the source, their flags too",
    "the trees of the other engine stay",
    "what is there already is not copied",
    "a tree with an anydata is copied",
    "a target has the trees of the engines from the candidate, the others from running",
    "a target copies each of its trees once",
]

for check in CHECKS:
    TestEngineCompare.okfail("engine compare: %s: " % check)
