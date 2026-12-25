# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtEditWay(frrtest.TestMultiOut):
    program = "./test_mgmt_edit_way"


# The rules of test_mgmt_edit_way.c, in the order the program prints them.
RULES = [
    "the root goes the normal way",
    "an edit with data or another operation goes the normal way",
    "a delete of an unknown module goes the normal way",
    "a delete outside the admitted engines is refused",
    "a delete that finds its node in another engine goes the normal way",
    "a delete whose copy is needed after it goes the normal way",
    "a delete below the root inside the admitted engines goes the fast way",
    "every one of 1024 inputs has exactly one rule",
    "the fast way changes only the admitted engine of its xpath",
]

for rule in RULES:
    TestMgmtEditWay.okfail("rule, %s" % rule)
