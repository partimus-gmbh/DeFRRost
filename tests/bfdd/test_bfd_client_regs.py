# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdClientRegs(frrtest.TestMultiOut):
    program = "./test_bfd_client_regs"


TestBfdClientRegs.okfail("two users of one session: bfdd holds what they monitor")
TestBfdClientRegs.okfail("three users of one session: bfdd holds what they monitor")
TestBfdClientRegs.okfail(
    "two users of one multi-hop session on two interfaces: bfdd holds what they monitor"
)
TestBfdClientRegs.okfail(
    "three users of one multi-hop session on three interfaces: bfdd holds what they monitor"
)
TestBfdClientRegs.okfail("counts: single-hop users W and eth0")
TestBfdClientRegs.okfail("counts: single-hop users W, eth0 and eth1")
TestBfdClientRegs.okfail("counts: multi-hop users from S and T")
TestBfdClientRegs.okfail("counts: multi-hop users from S, T and S")
