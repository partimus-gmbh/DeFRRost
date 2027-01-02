# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbOrder(frrtest.TestMultiOut):
    program = "./test_order"


TestNbOrder.okfail("every new order")
TestNbOrder.okfail("two moves behind each other")
TestNbOrder.okfail("a swap and its reverse")
