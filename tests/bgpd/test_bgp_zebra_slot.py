# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpZebraSlot(frrtest.TestMultiOut):
    program = "./test_bgp_zebra_slot"


# the cases of test_bgp_zebra_slot.c, in the order it runs them
CASES = [
    "the slot after a change",
    "two numbers of a table",
    "zebra's answer for a table",
    "one MAC",
    "one MAC, this node wins a tie",
    "an address with two MACs",
    "an address with two MACs, this node wins a tie",
    "an address with three MACs",
    "nothing sent before the connection is lost",
]

for case in CASES:
    TestBgpZebraSlot.okfail(case)
