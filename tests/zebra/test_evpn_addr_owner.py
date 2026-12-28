# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnAddrOwner(frrtest.TestMultiOut):
    program = "./test_evpn_addr_owner"


TestEvpnAddrOwner.okfail("every event in every state")
TestEvpnAddrOwner.okfail("two words in one burst with a move")
TestEvpnAddrOwner.okfail("each planted mistake is found")
