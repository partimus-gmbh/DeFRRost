# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestLabelHold(frrtest.TestMultiOut):
    program = "./test_label_hold"


# The lines are matched in the order the program prints them.
for line in (
    "every state, event and session",
    "every way of a hold of two ranges",
    "every way of a hold of one range that the daemon asks for itself",
    "a zebra that kept the ranges of an earlier session is noticed",
    "two holds that want the same range",
):
    TestLabelHold.okfail(line)
