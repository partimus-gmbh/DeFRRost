# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseNeighbor(frrtest.TestMultiOut):
    program = "./test_bgp_clause_neighbor"


TestBgpClauseNeighbor.okfail("each form at each place")
TestBgpClauseNeighbor.okfail("neighbors without an interface and a group")
TestBgpClauseNeighbor.okfail("which conditions read the receiver")
