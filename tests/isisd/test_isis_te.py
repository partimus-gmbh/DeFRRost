# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisTe(frrtest.TestMultiOut):
    program = "./test_isis_te"


TestIsisTe.okfail("an LSP of a system makes its node")
TestIsisTe.okfail("an LSP of system ID 0 makes none")
TestIsisTe.okfail("the end of the LSP of system ID 0 takes no node")
TestIsisTe.okfail("the end of an LSP of a system takes its node")
