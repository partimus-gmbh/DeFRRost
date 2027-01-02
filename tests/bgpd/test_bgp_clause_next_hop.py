# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseNextHop(frrtest.TestMultiOut):
    program = "./test_bgp_clause_next_hop"


TestBgpClauseNextHop.okfail("each form of a next hop against addresses and lists")
TestBgpClauseNextHop.okfail("a next hop that drops")
