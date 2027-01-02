# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestForkAlone(frrtest.TestMultiOut):
    program = "./test_fork_alone"


TestForkAlone.okfail("a process alone: the child goes on")
TestForkAlone.okfail("beside a thread that holds a mutex: refused")
TestForkAlone.okfail("beside a thread that holds nothing now: refused")
TestForkAlone.okfail("a thread that has ended: the child goes on")
TestForkAlone.okfail("beside a busy event loop that stands: the child goes on")
TestForkAlone.okfail("five children, one behind the other")
TestForkAlone.okfail("five children, two beside each other")
TestForkAlone.okfail("five children, all at once")
