# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpDpathAggregate(frrtest.TestMultiOut):
    program = "./test_bgp_dpath_aggregate"


for shape in [
    "beside its routes",
    "in place of its routes",
    "in place of the routes of a map",
]:
    TestBgpDpathAggregate.okfail(
        "an aggregate %s and the domains of its contributors" % shape
    )
