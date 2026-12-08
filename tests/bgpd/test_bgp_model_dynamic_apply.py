# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelDynamicApply(frrtest.TestMultiOut):
    program = "./test_bgp_model_dynamic_apply"


# the cases of test_bgp_model_dynamic_apply.c, in the order it runs them
CASES = [
    "ranges: a tree with a range is taken",
    "ranges: the range is in the instance's table",
    "ranges: the limit is the default",
    "ranges: two more ranges, in the order of the table",
    "ranges: the limit is the tree's",
    "ranges: a range removed and one moved to another group",
    "ranges: the password of the group is the ranges'",
    "ranges: a changed password of the group",
    "ranges: the password of the group removed",
    "ranges: the container removed",
    "ranges: the limit is the default again",
    "cold start: the instance ends with the tree",
    "cold start: the table equals the live change's",
    "cold start: the limit equals the live change's",
]

for case in CASES:
    TestBgpModelDynamicApply.okfail(case)
