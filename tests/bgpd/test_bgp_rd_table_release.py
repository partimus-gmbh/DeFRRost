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
    "a table whose RD's node a holder lets go goes in the next event",
    "more tables than one event takes go in the next event",
    "an EVPN table listed when the instance hides goes while it is hidden",
    "an EVPN table emptied while the instance is hidden goes",
    "a hidden default taken into configuration keeps its emptied tables",
    "a batch of clearing that resumes holds nothing when it is done",
    "the RIB numbers its changes on across the release of an RD's table",
    "the purge of an instance going down reads no RD's table as paths",
]:
    TestBgpRdTableRelease.okfail("rd table release, %s" % case)
