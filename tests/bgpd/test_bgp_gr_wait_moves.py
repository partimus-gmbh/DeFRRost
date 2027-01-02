# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH

import frrtest


class TestBgpGrWaitMoves(frrtest.TestMultiOut):
    program = "./test_bgp_gr_wait_moves"


TestBgpGrWaitMoves.okfail("how far away a neighbor is")
TestBgpGrWaitMoves.okfail("what ends when these neighbors are left")
TestBgpGrWaitMoves.okfail("whom the timer of a tier gives up")
for distance in ["direct", "of unknown distance", "multihop"]:
    for restart in ["", ", bgpd restarts gracefully"]:
        TestBgpGrWaitMoves.okfail("every order, neighbors %s%s" % (distance, restart))
for fault in [
    "nobody opens a table that never opened",
    "every commit is a move",
    "no commit is a move",
    "nobody sees a neighbor go",
    "a table that never opened ends for a multihop neighbor",
]:
    TestBgpGrWaitMoves.okfail("the checks find it when %s" % fault)
