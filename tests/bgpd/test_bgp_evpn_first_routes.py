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
    "planted: a neighbor that is not up is not waited for",
    "planted: a session goes down, and nobody looks",
    "planted: the answer stays behind the last session",
    "planted: an End-of-RIB that is owed has the short limit",
    "planted: nobody looks when a limit is over",
    "planted: a second session that comes back is waited for again",
    "planted: a new neighbor is taken for one that gave its routes",
    "planted: all neighbors begin again with a new one",
):
    TestBgpEvpnFirstRoutes.okfail(line)
TestBgpEvpnFirstRoutes.exit_cleanly()
