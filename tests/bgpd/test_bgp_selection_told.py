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
]:
    TestBgpSelectionTold.okfail("who is told, %s" % case)
