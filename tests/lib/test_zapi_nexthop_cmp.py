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
    "a name with another part is another nexthop, and one without a name",
    "a name is read as it was sent, one that says nothing is refused",
    "a nexthop with a name and a label is refused",
    "a gateway with a name is refused",
    "an interface with a name is refused",
):
    TestZapiNexthopCmp.okfail(case)
