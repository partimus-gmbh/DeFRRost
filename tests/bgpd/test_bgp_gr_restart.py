# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH

import frrtest


class TestBgpGrRestart(frrtest.TestMultiOut):
    program = "./test_bgp_gr_restart"


TestBgpGrRestart.okfail("what lets a wait open")
TestBgpGrRestart.okfail("when the restart is over")
for start in [
    "the instances restart",
    "bgpd restarts",
    "bgpd restarts, mgmtd is late",
]:
    for hold in [
        "the neighbors",
        "the installation",
        "the selection",
        "zebra's answers",
    ]:
        TestBgpGrRestart.okfail("%s, held by %s" % (start, hold))
for fault in [
    "only a table that completes ends the restart",
    "the restart lets waits open",
    "the restart does not wait for the load",
    "a load whose time is up does not count",
    "the first configuration is not waited for",
    "a table that never opened gets a second tier",
    "the tables of a deleted instance count",
    "nobody looks when the role goes",
]:
    TestBgpGrRestart.okfail("the checks find it when %s" % fault)
