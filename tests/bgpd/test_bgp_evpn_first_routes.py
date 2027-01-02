# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnFirstRoutes(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_first_routes"


# The lines are matched in the order the program prints them.
for line in (
    "every sequence of events, at each limit and beside it",
    "the word for zebra behind every sequence of events",
    "planted: a neighbor that is not up is not waited for",
    "planted: a session goes down, and nobody looks",
    "planted: the answer stays behind the last session",
    "planted: an End-of-RIB that is owed has the short limit",
    "planted: nobody looks when a limit is over",
    "planted: a second session that comes back is waited for again",
    "planted: a new neighbor is taken for one that gave its routes",
    "planted: all neighbors begin again with a new one",
    "planted: a fact is told in the middle of its event",
    "planted: a route that is not selected yet is passed",
    "planted: a route on its way to another instance is passed",
    "planted: a route that is not sent yet is passed",
    "planted: nobody looks when all is selected",
    "planted: the word waits for each route that comes later",
    "planted: the last range goes, and nobody looks",
    "planted: the configuration has nobody for a moment",
    "planted: a new zebra is not told",
    "planted: the table waits for a restart, and nobody asks",
    "planted: a selection that was due is put off, and nobody looks",
):
    TestBgpEvpnFirstRoutes.okfail(line)
TestBgpEvpnFirstRoutes.exit_cleanly()
