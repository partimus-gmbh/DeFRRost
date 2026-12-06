# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRdTableRelease(frrtest.TestMultiOut):
    program = "./test_bgp_rd_table_release"


# The cases in the order the program prints them.
for case in [
    "an emptied table goes with its RD's node in the event",
    "a table filled again before the event stays",
    "a table whose RD's node is held stays until it empties again",
    "a table detached while on the list goes with the list's lock",
    "two tables emptied in one turn go in one event",
    "a table emptied twice in one turn is on the list once",
    "nothing is listed while the instance is deleted, and again after",
]:
    TestBgpRdTableRelease.okfail("rd table release, %s" % case)
