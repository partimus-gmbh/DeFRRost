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
    "planted: a missing neighbor has the short time where one node may be open",
    "planted: a missing neighbor has the startup delay for all",
    "planted: a new neighbor has the startup delay on a node that runs",
    "planted: zebra names another startup delay, and nobody looks",
    "planted: a neighbor passes on routes of others, and it does not count",
    "planted: a neighbor that passes on counts before it gave its routes",
    "planted: a neighbor that passed on counts behind its session",
    "planted: a neighbor that can not be reached has the startup delay",
    "planted: a route that comes back leaves the wait short",
    "planted: the ten seconds go on over a break of the route",
    "planted: a neighbor whose time is over is named",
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
    "planted: a leaf without a next hop is passed",
    "planted: what the zebra before said of a next hop counts",
    "planted: the time of a leaf without a route is over, and nobody looks",
    "planted: a leaf whose route comes and goes has its time each time",
    "planted: the route to a leaf is there, and nobody looks",
    "planted: a leaf without a next hop goes, and nobody looks",
    "planted: the routes of a leaf that has its next hop are passed",
    "planted: in is taken back when a leaf loses its next hop",
):
    TestBgpEvpnFirstRoutes.okfail(line)
TestBgpEvpnFirstRoutes.exit_cleanly()
