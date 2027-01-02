# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestWorkQueueFree(frrtest.TestMultiOut):
    program = "./test_work_queue_free"


# The cases in the order the program prints them.
for case in [
    "one without work",
    "each item once, the first one first",
    "an item that comes on the way",
    "the work of a full table in a short time",
]:
    TestWorkQueueFree.okfail("work queue free: %s" % case)
