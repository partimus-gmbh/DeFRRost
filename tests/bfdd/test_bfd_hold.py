# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdHold(frrtest.TestMultiOut):
    program = "./test_bfd_hold"


TestBfdHold.okfail("every cell of the table")
TestBfdHold.okfail("every commit applied, with clients between prepare and apply")
TestBfdHold.okfail("every commit aborted, with clients between prepare and abort")
TestBfdHold.okfail("a shutdown frees what is held")
