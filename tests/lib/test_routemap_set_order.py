# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestRoutemapSetOrder(frrtest.TestMultiOut):
    program = "./test_routemap_set_order"


TestRoutemapSetOrder.okfail("the clauses that write one attribute are all in its group")
TestRoutemapSetOrder.okfail("one order whatever the history: communities")
TestRoutemapSetOrder.okfail("one order whatever the history: large communities")
TestRoutemapSetOrder.okfail("one order whatever the history: extended communities")
TestRoutemapSetOrder.okfail("one order whatever the history: AS path")
TestRoutemapSetOrder.okfail("one order whatever the history: metric")
TestRoutemapSetOrder.okfail("one order whatever the history: VPN next hop")
TestRoutemapSetOrder.okfail("one order whatever the history: global IPv6 next hop")
TestRoutemapSetOrder.okfail("one order whatever the history: EVPN gateway IP")
TestRoutemapSetOrder.okfail("one order whatever the history: EVPN MPLS Label1")
TestRoutemapSetOrder.okfail(
    "one order whatever the history: EVPN MPLS Label2 and label of type 5"
)
TestRoutemapSetOrder.okfail("one order whatever the history: next hops of all families")
TestRoutemapSetOrder.okfail("one order whatever the history: AIGP and metric")
TestRoutemapSetOrder.okfail(
    "one order whatever the history: clauses of several attributes"
)
TestRoutemapSetOrder.okfail(
    "rules without a clause keep the order of their arrival, after the clauses"
)
TestRoutemapSetOrder.exit_cleanly()
