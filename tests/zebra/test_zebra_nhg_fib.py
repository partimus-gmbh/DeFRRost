# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraNhgFib(frrtest.TestMultiOut):
    program = "./test_zebra_nhg_fib"


# the cases of test_zebra_nhg_fib.c, in the order it runs them
CASES = [
    "a group nothing happens to is sent once",
    "a member ready while the group is on its way joins it",
    "a member ready after the group is installed joins it",
    "a member without a link leaves the others their group and joins it later",
    "a member the kernel refused once joins at the next request",
    "a member the kernel refuses leaves the others their group",
    "a member lost while the group is on its way leaves the others their group",
    "a group that loses a member is sent again without it",
    "answers of before a flap install nothing",
    "answers of before a flap install nothing, one member",
    "an answer to the group before does not install its replacement",
    "a refused replacement is sent again",
    "a refused replacement is deleted in the end",
    "every order of events ends with the group as it is",
]

for case in CASES:
    TestZebraNhgFib.okfail(case)
