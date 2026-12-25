# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraCommandQueues(frrtest.TestMultiOut):
    program = "./test_zebra_command_queues"


# the cases of test_zebra_command_queues.c, in the order it runs them
CASES = [
    "the commands that wait for room are those that queue something",
    "a handler that queues something and does not say so is found",
    "no command queues something without saying so",
]

for case in CASES:
    TestZebraCommandQueues.okfail(case)
