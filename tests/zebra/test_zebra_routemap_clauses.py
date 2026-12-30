# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRoutemapClauses(frrtest.TestMultiOut):
    program = "./test_zebra_routemap_clauses"


TestZebraRoutemapClauses.okfail(
    "a clause of the other family is false, one with an empty list too"
)
TestZebraRoutemapClauses.okfail("an IPv4 prefix length takes an IPv4 route")
TestZebraRoutemapClauses.okfail("an IPv4 prefix length does not take an IPv6 route")
TestZebraRoutemapClauses.okfail("an IPv6 prefix length takes an IPv6 route")
TestZebraRoutemapClauses.okfail("an IPv6 prefix length does not take an IPv4 route")
TestZebraRoutemapClauses.okfail(
    "the values that each rule takes are those of the list, and the table says so"
)
TestZebraRoutemapClauses.exit_cleanly()
