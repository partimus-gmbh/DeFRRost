# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpDpath(frrtest.TestMultiOut):
    program = "./test_bgp_dpath"


# the rules in the order the program asks them
for line in [
    "where a path comes from: ",
    "a looped path: ",
    "a leak: ",
    "an announcement: ",
    "the step of the selection: ",
    "an aggregate: ",
    "what a commit refuses: ",
]:
    TestBgpDpath.okfail(line)
