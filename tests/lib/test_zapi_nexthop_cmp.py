# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZapiNexthopCmp(frrtest.TestMultiOut):
    program = "./test_zapi_nexthop_cmp"


# The lines are matched in the order the program prints them.
for case in (
    "the same VNI is the same nexthop",
    "VNIs that differ above the lowest byte differ",
    "an MPLS label is no VNI of the same number",
    "a nexthop without a label is no labelled one",
    "a count beyond the labels compares the labels alone",
):
    TestZapiNexthopCmp.okfail(case)
