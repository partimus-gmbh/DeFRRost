# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEventExecuteThreads(frrtest.TestMultiOut):
    program = "./test_event_execute_threads"


TestEventExecuteThreads.okfail("events of two threads")
