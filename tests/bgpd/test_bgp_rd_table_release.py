# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRdTableRelease(frrtest.TestMultiOut):
    program = "./test_bgp_rd_table_release"


# The cases in the order the program prints them.
cases = [
    "an emptied table goes with its RD's node in the event",
    "a table filled again before the event stays",
    "a table emptied under a walk on its RD's node goes in the event",
    "a table detached while on the list leaves the list and goes at once",
    "two tables emptied in one turn go in one event",
    "a table emptied twice in one turn is on the list once",
    "nothing is listed while the instance is deleted, and again after",
    "a table whose RD's node a holder lets go goes in the next event",
    "a give back after the detach lists nothing and frees the RD's node",
    "more tables than one event takes go in the next event",
    "an event counts the held tables it passes over in its budget",
    "a batch of clearing that resumes holds nothing when it is done",
    "the RIB numbers its changes on across the release of an RD's table",
    "a held table detached at the end numbers its own changes",
]

# Each case on the VPN RIB (RDs in a trie), then on the EVPN RIB (unique mode).
for mode in ["", "in unique mode, "]:
    for case in cases:
        TestBgpRdTableRelease.okfail("rd table release, %s%s" % (mode, case))
TestBgpRdTableRelease.okfail(
    "rd table release, the purge of an instance going down reads no RD's table as paths"
)
