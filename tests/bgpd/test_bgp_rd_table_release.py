# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRdTableRelease(frrtest.TestMultiOut):
    program = "./test_bgp_rd_table_release"


# The cases in the order the program prints them.
cases = [
    "an emptied table goes out of its root in the event",
    "a table filled again before the event stays",
    "a table emptied under a walk that holds it goes in the event",
    "a table detached while on the list leaves the list and goes at once",
    "two tables emptied in one turn go in one event",
    "a table emptied twice in one turn is on the list once",
    "nothing is listed while the instance is deleted, and again after",
    "a table a holder lets go goes in the next event",
    "a give back after the detach lists nothing and frees the table",
    "a table made and given up without a destination goes in the event",
    "a get finds an emptied table on the list and holds it",
    "more tables than one event takes go in the next event",
    "an event counts the held tables it passes over in its budget",
    "a batch of clearing that resumes holds nothing when it is done",
    "a batch of clearing goes on at the next RD after its RD went",
    "the RIB numbers its changes on across the release of an RD's table",
    "a held table detached at the end numbers its own changes",
    "queued work holds its destination's table like any holder",
    "a destination queued while the instance ends keeps its table to the queue",
    "the last named holder of a detached table leaves it to the queue that holds it",
]

# Each case on the VPN RIB (RDs in a trie), then on the EVPN RIB (unique mode).
for mode in ["", "in unique mode, "]:
    for case in cases:
        TestBgpRdTableRelease.okfail("rd table release, %s%s" % (mode, case))
TestBgpRdTableRelease.okfail(
    "rd table release, the purge of an instance going down reads no RD's table as paths"
)
