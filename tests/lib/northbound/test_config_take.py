# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbConfigTake(frrtest.TestMultiOut):
    program = "./test_config_take"


# The checks of test_config_take.c, in the order the program prints them.
CHECKS = [
    "the receiver has the tree itself and its version",
    "the giver has no tree",
    "the tree outlives the giver",
    "a giver without a version leaves that of the receiver",
    "a replace that preserves the source copies it",
    "the hooks see the old tree in running and the new one in the candidate",
    "running has the tree of the candidate itself",
    "the candidate has no tree",
    "running outlives the candidate",
    "an abort leaves both trees where they were",
    "so does a candidate that is refused",
    "the other apply leaves the candidate its tree",
    "the next candidate starts from the tree that moved",
]

for check in CHECKS:
    TestNbConfigTake.okfail("take: %s: " % check)
