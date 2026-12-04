# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNeighborCli(frrtest.TestMultiOut):
    program = "./test_bgp_neighbor_cli"


# The frame's own cases, in the order the program prints them.
for case in [
    "the stand-ins asked directly",
    "a flag of one neighbor",
    "a flag of the group",
    "the dynamic neighbor",
]:
    TestBgpNeighborCli.okfail("the frame, %s" % case)
