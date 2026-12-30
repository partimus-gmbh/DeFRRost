# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseCounts(frrtest.TestMultiOut):
    program = "./test_bgp_clause_counts"


TestBgpClauseCounts.okfail("the bounds of a count")
TestBgpClauseCounts.okfail("the words beside a list")
TestBgpClauseCounts.okfail("the words beside patterns")
TestBgpClauseCounts.okfail("the bounds of the length of an AS path")
