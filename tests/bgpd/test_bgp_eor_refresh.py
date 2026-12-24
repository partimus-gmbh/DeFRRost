# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEorRefresh(frrtest.TestMultiOut):
    program = "./test_bgp_eor_refresh"


for case in [
    "a table without a route has End-of-RIB at once",
    "not while the table is still to be announced",
    "behind it, also when it has no route",
]:
    TestBgpEorRefresh.okfail("eor refresh, %s" % case)
