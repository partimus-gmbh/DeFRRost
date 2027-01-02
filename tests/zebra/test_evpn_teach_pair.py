# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnTeachPair(frrtest.TestMultiOut):
    program = "./test_evpn_teach_pair"


TestEvpnTeachPair.okfail("every state, event and refusal")
TestEvpnTeachPair.okfail("what has the names")
TestEvpnTeachPair.onesimple("end.")
