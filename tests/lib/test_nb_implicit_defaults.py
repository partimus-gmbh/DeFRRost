# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbImplicitDefaults(frrtest.TestMultiOut):
    program = "./test_nb_implicit_defaults"


# The checks of test_nb_implicit_defaults.c, in the order the program prints them.
CHECKS = [
    "a path fills the defaults below the first node it created",
    "a created list entry keeps its key as given",
    "no state node is made",
    "an existing node is not touched, a created one is filled",
    "a destroyed leaf holds its default again",
    "a destroyed container without presence holds its defaults again",
    "a destroyed container with presence stays destroyed",
]

for check in CHECKS:
    TestNbImplicitDefaults.okfail("implicit defaults: %s: " % check)
