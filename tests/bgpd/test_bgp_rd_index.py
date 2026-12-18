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
    "a claim takes a free index or names the holder",
    "exhaustion returns false, never an index taken",
    "every index reserved, the allocation fails",
    "exhaustion with each holder kind: no index, a wait",
    "a release gives the index to a waiter, no commit in between",
    "a waiter for one index against a waiter for any",
    "a claim moved by the router-id gets its index at the release",
    "a wait ends with the release, a later claim or a success",
    "the end of the reservations gives an index to a waiter",
    "a kind without a grant function keeps waiting",
]:
    TestBgpRdIndex.okfail("rd index, %s" % case)
