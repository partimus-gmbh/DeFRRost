# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrKept(frrtest.TestMultiOut):
    program = "./test_bgp_gr_kept"


# the cases in the order the program prints them, the faults it has to find first
for case in [
    "every sequence of events",
    "the time ends no wait",
    "the sessions wait again behind a loss",
    "the word goes with its connection",
    "half a word counts",
    "the word stands with an older zebra",
    "nobody starts the sessions",
    "the timer runs on",
    "a bgpd without zebra waits",
    "no table looks at the word",
    "the word of a zebra that starts later counts",
    "a session waits for zebra",
    "without any zebra until the time is over",
    "with an older zebra until its inventory ends",
    "with one that hangs in its word until the time is over",
    "a bgpd that runs without zebra does not wait",
    "which node only passes a family on",
    "when nothing was kept",
    "a leaf that boots",
    "a router that boots",
    "a leaf whose bgpd restarts",
    "a reflector that boots",
    "a route server that boots",
    "a spine without clients that boots",
    "a leaf that is a reflector too",
    "a bgpd that installs nothing",
    "the bit is for a restart, configured, with something kept",
]:
    TestBgpGrKept.okfail(case)

TestBgpGrKept.exit_cleanly()
