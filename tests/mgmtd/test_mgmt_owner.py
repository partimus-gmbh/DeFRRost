# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtOwner(frrtest.TestMultiOut):
    program = "./test_mgmt_owner"


# The cases of test_mgmt_owner.c, in the order the program prints them.
PARTS = [
    "walk of three sessions without loads and init",
    "walk of two sessions with loads and init",
]

CHECKS = [
    "admission as the table says",
    "one holder per cell",
    "no later change erased",
    "one end per op with its row's effects",
    "no op while backends read running",
    "an end releases exactly its own",
    "busy names a present holder",
    "a refusal changes nothing",
    "a failed edit puts back what it changed",
    "nothing of another session during a load",
    "progress after cleanup",
    "the mark of a candidate that may differ",
]

SEQUENCES = [
    "nothing comes between an edit and its end",
    "the holder edits during its own commit",
    "a native session ends during its commit",
    "a native session unlocks during its commit",
    "a refused edit with commit keeps what others staged",
    "an abort puts running back",
    "a commit without change",
    "init and commits exclude each other with two readers",
    "an empty first configuration",
    "a refusal, a lost backend and the timer",
    "a load on a candidate with changes not committed is refused",
    "a refused load puts nothing back",
    "a load commits both engines in one op",
    "the loader ends during its load",
    "commits and edits wait for a file load",
    "a refusal names its holder from the record",
    "terminate with every op outstanding",
    "an unlock of another's cell is refused",
    "an exclusive entry on a dirty candidate",
    "a classic batch without the candidate lock",
    "an edit that changed another engine",
    "a commit that cannot start",
    "an implicit command whose commit is not sent",
    "nothing before mgmtd's files are read",
    "a second lock and an unlock of a free cell",
    "a failed load gives way to another load",
    "the mark of an MD-CLI edit, its commit and a reset",
    "a failed edit leaves the mark as it was",
    "an equal candidate clears the mark outside an op",
    "a commit without change keeps the mark, an abort clears it",
    "the dropped lines of a load clear the mark",
]

for part in PARTS:
    for check in CHECKS:
        TestMgmtOwner.okfail("%s, %s: " % (part, check))
for seq in SEQUENCES:
    TestMgmtOwner.okfail("sequence %s: " % seq)
