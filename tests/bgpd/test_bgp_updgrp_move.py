# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpUpdgrpMove(frrtest.TestMultiOut):
    program = "./test_bgp_updgrp_move"


# The cases in the order the program prints them.
for case in [
    "one neighbor, the condition is not met any more",
    "one neighbor, the condition becomes met",
    "two neighbors, the condition is not met any more",
    "two neighbors, the condition becomes met",
    "one neighbor, a setting",
    "one of two neighbors, a setting",
    "one of two neighbors, a policy that refuses",
    "one of two neighbors, its limit of paths goes from 3 to 1",
    "one of two neighbors, a limit of paths is set",
    "one of two neighbors, fewer of the best paths",
    "the condition becomes met, a limit of 1 path",
    "the condition becomes met, one path beside the best",
    "the condition becomes met, all paths",
    "one neighbor, the table not announced yet",
    "two neighbors, the table not announced yet",
    "two neighbors, the table not announced yet, the condition becomes met",
    "nothing again, one neighbor, the condition was met",
    "nothing again, one neighbor, it becomes met",
    "nothing again, two neighbors, the condition was met",
    "nothing again, two neighbors, it becomes met",
    "one of two neighbors asks for all again",
    "both neighbors ask for all again",
    "one of two neighbors asks for all again and moves",
    "two neighbors, the configuration changes, one subgroup",
    "the link of a session, where it decides which routes go out",
]:
    TestBgpUpdgrpMove.okfail("update group move, %s" % case)
