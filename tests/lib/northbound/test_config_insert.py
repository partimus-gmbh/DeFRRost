# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbConfigInsert(frrtest.TestMultiOut):
    program = "./test_config_insert"


# The checks of test_config_insert.c, in the order the program prints them.
CHECKS = [
    "the result is that of a merge, for every pair",
    "it validates",
    "the root is the first node",
    "the vty commits after mgmtd took another case",
    "the case of mgmtd stays and the staged one is gone",
]

for check in CHECKS:
    TestNbConfigInsert.okfail("insert: %s: " % check)
