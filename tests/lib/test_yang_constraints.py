# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestYangConstraints(frrtest.TestMultiOut):
    program = "./test_yang_constraints"


# The checks of test_yang_constraints.c, in the order the program prints them.
CHECKS = [
    "a tree of the MD-CLI is mgmtd's to ask",
    "/policy is mgmtd's to ask",
    "a tree of the daemon's lines is not",
    "nor a module with roots of both",
    "nor one with a must that looks into such a tree",
    "nor one in which a module of the daemon's lines has nodes",
    "must, mandatory, the number of elements and unique are left to mgmtd",
    "a must between the daemon's own lines is asked",
    "a must that looks at the daemon's own lines is asked",
    "a must in a node of the daemon's lines is asked",
    "a leafref without its target is refused",
    "a refusal tells every error of the tree",
    "the implicit nodes are made, those with a when too",
    "none is made whose when is false",
]

for check in CHECKS:
    TestYangConstraints.okfail("constraints: %s: " % check)
