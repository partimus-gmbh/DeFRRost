# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRdIndex(frrtest.TestMultiOut):
    program = "./test_bgp_rd_index"


# The cases in the order the program prints them.
for case in [
    "the first index is 1, never 0",
    "a released index is given again",
    "a release by another object or of 0 changes nothing",
    "the allocation skips reserved indexes",
    "a reservation over a holder reports the holder",
    "the release of a reserved index notifies its owner",
    "a claim takes a free index or names the holder",
    "exhaustion returns false, never an index taken",
    "every index reserved, the allocation fails",
]:
    TestBgpRdIndex.okfail("rd index, %s" % case)
