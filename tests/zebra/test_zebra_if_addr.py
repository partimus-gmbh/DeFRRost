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
    "news in front of a refusal and behind it",
    "configured again while its delete is out",
    "every sequence of nine events",
    "a zebra that reads no answer is found",
    "a zebra that forgets what came meanwhile is found",
    "a zebra that forgets a refused delete is found",
):
    TestZebraIfAddr.okfail(line)
