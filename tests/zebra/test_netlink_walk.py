# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNetlinkWalk(frrtest.TestMultiOut):
    program = "./test_netlink_walk"


# the cases of test_netlink_walk.c, in the order it runs them
CASES = [
    "every order: a dump is asked for only when none is on the socket",
    "every order: rows are handed on only when a dump ended whole",
    "every order: no more dumps than allowed",
    "every order: an event out of its place changes nothing",
    "every order: a second dump for a row that went, no third",
    "every order: the end has the last error, or none and the rows",
    "every order: a whole dump is not lost by a second one that fails",
    "every order: a failure that can pass is asked again, another one is not",
    "ten dumps that fail are the end",
    "a table that loses rows all the time is dumped twice",
    "every mix: zebra ends with no row that the kernel has not",
    "every mix: with rows that the kernel has told of it would",
    "every mix: no row is passed over that a read in one go has",
    "every mix: fewer are passed over than by a read in one go",
    "every mix: with zebra's own writes during the first dump others would be",
    "without room only rows wait, the dump goes on",
    "every crowd: no row goes on without room",
    "every crowd: what waits for zebra has a bound",
    "every crowd: the read ends when there is room",
]

for case in CASES:
    TestNetlinkWalk.okfail(case)
