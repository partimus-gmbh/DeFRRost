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
    "one neighbor, the table not announced yet",
    "two neighbors, the table not announced yet",
    "two neighbors, the table not announced yet, the condition becomes met",
]:
    TestBgpUpdgrpMove.okfail("update group move, %s" % case)
