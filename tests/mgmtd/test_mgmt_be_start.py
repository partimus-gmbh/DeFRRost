# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtBeStart(frrtest.TestMultiOut):
    program = "./test_mgmt_be_start"


# The checks of test_mgmt_be_start.c, in the order the program prints them.
CHECKS = [
    "walk, the connection is as far as the sequence says",
    "walk, the last end is the one the sequence says",
    "walk, the reason is the text of the event that ended the connection",
    "walk, a backend with its configuration has nothing to report",
    "walk, a backend that is down after a connection has an end to report",
    "words, every end has a name and a text of its own",
]

for check in CHECKS:
    TestMgmtBeStart.okfail("%s: " % check)
