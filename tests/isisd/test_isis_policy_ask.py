# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisPolicyAsk(frrtest.TestMultiOut):
    program = "./test_isis_policy_ask"


for case in (
    "redistribute: an accept gives what the policy sets, a metric of 0 too",
    "redistribute: an entry for IPv6 is for the routes of IPv6 alone",
    "redistribute: without an action the route is the same",
    "redistribute: a route that no entry takes is rejected",
    "redistribute: a name that nothing defines rejects",
    "prefixes: a set takes what a prefix list with the same entry permits",
    "prefixes: no filter takes every one",
    "prefixes: a name that nothing defines takes none",
    "prefixes: a set without an entry takes none",
):
    TestIsisPolicyAsk.okfail(case)
TestIsisPolicyAsk.exit_cleanly()
