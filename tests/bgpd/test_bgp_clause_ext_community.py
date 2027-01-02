# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseExtCommunity(frrtest.TestMultiOut):
    program = "./test_bgp_clause_ext_community"


TestBgpClauseExtCommunity.okfail("set")
TestBgpClauseExtCommunity.okfail("remove")
TestBgpClauseExtCommunity.okfail("add")
TestBgpClauseExtCommunity.okfail("remove all, open members and patterns")
TestBgpClauseExtCommunity.okfail("a value becomes another one of its type")
TestBgpClauseExtCommunity.okfail("fields that no community says")
TestBgpClauseExtCommunity.okfail("whether a policy sets a route target")
TestBgpClauseExtCommunity.okfail("the route targets behind every other row")
