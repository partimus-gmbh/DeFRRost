# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os
import frrtest

# the programs run in the build tree, the table is beside this file
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["VRRP_CASES_TBL"] = os.path.join(HERE, "test_vrrp_cases.tbl")


class TestVrrpUsers(frrtest.TestMultiOut):
    program = "./test_vrrp_users"


for line in (
    "the module loads",
    "every case is accepted, or refused for its reason",
    "nobody waits where nobody is",
    "a group that waits names what it waits for",
    "the ends of a subnet are no gateway",
    "two groups are refused exactly when they meet",
    "a set and a group are accepted, whatever they share",
    "of two users that meet the second one waits",
    "one that waits is in nobody's way",
):
    TestVrrpUsers.okfail(line)
