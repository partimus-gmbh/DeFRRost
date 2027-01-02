# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpIoWrites(frrtest.TestMultiOut):
    program = "./test_bgp_io_writes"


# The cases in the order the program prints them.
for case in [
    "a message before the writer schedules itself",
    "a message after the writer scheduled itself",
    "a message before the writer cancels itself",
    "a message after the writer cancelled itself",
    "a message after the writer found the queue empty",
    "a message for a socket without room",
    "a message for a dead socket",
    "an error of the socket while the session stops",
]:
    TestBgpIoWrites.okfail("io writes, %s" % case)
