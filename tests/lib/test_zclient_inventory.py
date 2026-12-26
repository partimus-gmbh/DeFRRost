# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientInventory(frrtest.TestMultiOut):
    program = "./test_zclient_inventory"


# The lines are matched in the order the program prints them.
for line in (
    "what the next zebra does not name ends at its marks",
    "an address with another peer is another address",
    "every link behind every other, another zebra",
    "every link behind every other, one session",
    "every world behind every other",
    "the same with every name configured",
    "an inventory that breaks off anywhere between two worlds",
    "two VRFs, and a zebra between two that names one no more",
):
    TestZclientInventory.okfail(line)
