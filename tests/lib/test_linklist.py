# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestLinklist(frrtest.TestMultiOut):
    program = "./test_linklist"


# The checks in the order the program prints them.
for check in [
    "every sequence of items: sorted, equal ones in the order they came",
    "items in ascending order: each compared once at most",
]:
    TestLinklist.okfail(check)
