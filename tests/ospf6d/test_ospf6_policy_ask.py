# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspf6PolicyAsk(frrtest.TestMultiOut):
    program = "./test_ospf6_policy_ask"


for case in (
    "redistribute: an accept gives what the policy sets, a metric of 0 too",
    "redistribute: without an action the route has the tag of zebra and no metric",
    "redistribute: a policy adds to the metric of the table",
    "redistribute: a route that no entry takes is rejected",
    "redistribute: a name that nothing defines rejects",
    "prefixes: a set takes what a prefix list with the same entry permits",
    "prefixes: no filter takes every one",
    "prefixes: a name that nothing defines takes none",
    "prefixes: a set without an entry takes none",
):
    TestOspf6PolicyAsk.okfail(case)
TestOspf6PolicyAsk.exit_cleanly()
