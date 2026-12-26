# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraIfAddr(frrtest.TestMultiOut):
    program = "./test_zebra_if_addr"


# The lines are matched in the order the program prints them.
for line in (
    "every state of an address",
    "every sequence of ten events",
    "a zebra that reads no answer is found",
):
    TestZebraIfAddr.okfail(line)
