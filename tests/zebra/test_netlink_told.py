# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNetlinkTold(frrtest.TestMultiOut):
    program = "./test_netlink_told"


# the cases of test_netlink_told.c, in the order it runs them
CASES = [
    "without a read nothing is kept",
    "what was told before a read does not count",
    "a read has what was told since it began, a later one less",
    "a row that is told again counts again",
    "one read ends, the other one keeps its rows",
    "behind the last read nothing is kept",
    "a row that is told twice is kept once",
    "the end goes over the rows once",
    "the flood rows of a VNI have hashes of their own",
    "two keys are two rows if one part of them differs",
    "and have two hashes",
    "three events: no word of the host is news twice",
    "three events: zebra has the host where the kernel has it",
    "neighbors, three events: no word of the host is news twice",
    "neighbors, three events: zebra has the host where the kernel has it",
    "neighbors: zebra has to note what it writes",
    "with messages that wait for the rows an old word would be news",
    "with the row of a look in front of the messages it would be too",
    "with rows that were told it would be too",
    "a message that the kernel sends behind the end of a read is news again",
]

for case in CASES:
    TestNetlinkTold.okfail(case)
