# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpSelectionTold(frrtest.TestMultiOut):
    program = "./test_bgp_selection_told"


# The cases in the order the program prints them.
for case in [
    "one best path",
    "one best path, repeated UPDATEs allowed",
    "one best path that waits for zebra",
    "a multipath",
    "labeled unicast from the unicast RIB",
    "labeled unicast from its own RIB",
    "a path that cannot be selected",
    "the IDs of paths in the unicast RIB",
    "the IDs of paths in the RIB of labeled unicast",
]:
    TestBgpSelectionTold.okfail("who is told, %s" % case)
