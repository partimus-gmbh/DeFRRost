# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraIfTold(frrtest.TestMultiOut):
    program = "./test_zebra_if_told"


TestZebraIfTold.okfail("in every state a client has what zebra has")
TestZebraIfTold.okfail("every fact with every event")
