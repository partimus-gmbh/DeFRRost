# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnMacOwner(frrtest.TestMultiOut):
    program = "./test_evpn_mac_owner"


TestEvpnMacOwner.okfail("every event in every state")
TestEvpnMacOwner.okfail("the port of a segment whose form is closed")
TestEvpnMacOwner.okfail("the last number does not wrap")
TestEvpnMacOwner.okfail("the marks of a set go with it")
TestEvpnMacOwner.okfail("who has a MAC is compared part by part")
