# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVtyshInput(frrtest.TestMultiOut):
    program = "./test_vtysh_input"


for line in (
    "lines",
    "an empty file",
    "a policy of today",
    "a file longer than the first buffer",
    "an old policy",
    "an old policy behind the first buffer",
    "no file",
    "a file that does not read",
    "a file with a NUL byte",
):
    TestVtyshInput.okfail(line)
TestVtyshInput.exit_cleanly()
