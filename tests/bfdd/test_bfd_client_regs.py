# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdClientRegs(frrtest.TestMultiOut):
    program = "./test_bfd_client_regs"


TestBfdClientRegs.okfail("two users of one session: bfdd holds what they monitor")
TestBfdClientRegs.okfail("three users of one session: bfdd holds what they monitor")
