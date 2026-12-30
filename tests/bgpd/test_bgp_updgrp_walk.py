# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpUpdgrpWalk(frrtest.TestMultiOut):
    program = "./test_bgp_updgrp_walk"


TestBgpUpdgrpWalk.okfail("a new group owes nothing before it is asked")
TestBgpUpdgrpWalk.okfail(
    "a new group leaves an announcement to its walk and takes a withdrawal"
)
TestBgpUpdgrpWalk.okfail("a refresh does not wait for the timer")
TestBgpUpdgrpWalk.okfail("a request before the first piece is no other walk")
TestBgpUpdgrpWalk.okfail("an open walk takes every change")
TestBgpUpdgrpWalk.okfail("a request on the way marks the place")
TestBgpUpdgrpWalk.okfail("the end of the table is not the end of a marked walk")
TestBgpUpdgrpWalk.okfail("the mark is")
TestBgpUpdgrpWalk.okfail(
    "a group that comes under other policies owes the table and takes every change"
)
TestBgpUpdgrpWalk.okfail("so does a group that was split off")
TestBgpUpdgrpWalk.okfail("one group in every state with every event")
TestBgpUpdgrpWalk.okfail("a request that is lost on the way is seen")
TestBgpUpdgrpWalk.okfail("a walk that ends with a mark is seen")
TestBgpUpdgrpWalk.okfail("a mark one destination early is seen")
TestBgpUpdgrpWalk.okfail("a walk that passes its mark is seen")
TestBgpUpdgrpWalk.okfail("a walk that is sent back by requests is seen")
TestBgpUpdgrpWalk.okfail("a change that is left to an open walk is seen")
TestBgpUpdgrpWalk.okfail("a walk of a copy is seen")
TestBgpUpdgrpWalk.okfail("a group that was split off and never asked for is seen")
TestBgpUpdgrpWalk.okfail("a refresh that ends with its first piece is seen")
TestBgpUpdgrpWalk.okfail("a group that goes and keeps its turn is seen")
TestBgpUpdgrpWalk.okfail("two groups merge with the same routes only")
TestBgpUpdgrpWalk.okfail("a merge by the versions alone is seen")
TestBgpUpdgrpWalk.okfail("three walks take turns")
TestBgpUpdgrpWalk.okfail("a walk that stays first is seen")
