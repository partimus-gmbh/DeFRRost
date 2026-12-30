# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspf6PolicyClauses(frrtest.TestMultiOut):
    program = "./test_ospf6_policy_clauses"


TestOspf6PolicyClauses.okfail("set, add and subtract over every metric")
TestOspf6PolicyClauses.okfail("the interface of the next hop, in its VRF")
TestOspf6PolicyClauses.okfail("the tag, also one that was set before")
TestOspf6PolicyClauses.okfail("the type of the metric")
TestOspf6PolicyClauses.okfail("the forwarding address")
TestOspf6PolicyClauses.okfail("what an asked policy leaves of the metric")
