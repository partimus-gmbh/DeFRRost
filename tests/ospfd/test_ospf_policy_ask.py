# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfPolicyAsk(frrtest.TestMultiOut):
    program = "./test_ospf_policy_ask"


for case in (
    "redistribute: an accept gives what the policy sets, a metric of 0 too",
    "redistribute: without an action the route has the tag of zebra and no metric",
    "redistribute: a condition does not read the tag of an earlier walk",
    "redistribute: a reject behind a change writes nothing",
    "redistribute: a name that nothing defines rejects",
    "redistribute: a policy reads the next hop and the metric of the table",
    "redistribute: a route without a next hop and an interface is a blackhole",
    "redistribute: one with an interface is none",
    "default: a condition reads the tag that the redistribution gave",
    "default: the route is the same behind a policy that sets",
    "default: a name that nothing defines rejects",
    "prefixes: a set takes what a prefix list with the same entry permits",
    "prefixes: no filter takes every one",
    "prefixes: a name that nothing defines takes none",
    "prefixes: a set without an entry takes none",
):
    TestOspfPolicyAsk.okfail(case)
TestOspfPolicyAsk.exit_cleanly()
