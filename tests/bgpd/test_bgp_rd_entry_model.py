# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRdEntryModel(frrtest.TestMultiOut):
    program = "./test_bgp_rd_entry_model"


# The rules in the order the program prints them.
for rule in [
    "no entry goes while a hold can still use it",
    "a listed entry is in its root and its owner is live",
    "one entry in a root per RD",
    "an event of an entry leaves the entries of the other root alone",
    "an entry is on the list once",
    "an entry that may go is listed and the event is scheduled",
    "the release event lists nothing it popped",
    "queued work gives back what it took by the end of the owner",
    "the release event frees no entry with a node or a hold",
    "the release event pops at most its budget and goes on later",
    "the end of the owner recovers every entry, also without the release event",
    "impossible events are refused and change nothing",
    "an entry out of its root is listed, held anew or linked never again",
    "every event the instance can make is accepted",
    "the count of an entry is its holds, the list's membership is none",
    "queued work that outlives the end of the owner and its named holders ends the entry",
]:
    TestBgpRdEntryModel.okfail("rd entry model, %s" % rule)
