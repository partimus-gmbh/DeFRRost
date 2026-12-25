# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtEditWay(frrtest.TestMultiOut):
    program = "./test_mgmt_edit_way"


# The rules of test_mgmt_edit_way.c, in the order the program prints them.
RULES = [
    "another operation is compared",
    "data outside the admitted engines is refused",
    "a replace of the root is compared",
    "an edit with data inside the admitted engines is known by its data",
    "an edit with data and its commit, admitted for several engines, is compared",
    "a delete of the root is compared",
    "a delete of an unknown module is compared",
    "a delete outside the admitted engines is refused",
    "a delete that finds its node in another engine is compared",
    "a delete below the root inside the admitted engines is known by its xpath",
    "a delete below the root with its commit, admitted for several engines, is compared",
    "every one of 5120 inputs has exactly one rule",
    "a copy is made for a comparison or a caller that needs it",
    "a commit admitted for several engines takes those the edit changed",
]

for rule in RULES:
    TestMgmtEditWay.okfail("rule, %s" % rule)
