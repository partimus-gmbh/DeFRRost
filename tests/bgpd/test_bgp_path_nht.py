# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPathNht(frrtest.TestMultiOut):
    program = "./test_bgp_path_nht"


# The checks in the order the program prints them.
for check in [
    "the answer is the table's for every path",
    "every line of the table is used",
    "the step is the table's for every pair of entries",
    "a path of a view is valid on any entry",
]:
    TestBgpPathNht.okfail(check)
