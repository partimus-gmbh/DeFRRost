# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPim6RoutemapClauses(frrtest.TestMultiOut):
    program = "./test_pim6_routemap_clauses"


TestPim6RoutemapClauses.okfail("a clause of the daemon's family matches")
TestPim6RoutemapClauses.okfail("a clause of the other family is false")
TestPim6RoutemapClauses.okfail("a list without an entry matches nothing")
TestPim6RoutemapClauses.okfail("the source of a (*,G) is the address zero")
TestPim6RoutemapClauses.okfail(
    "the values that each rule takes are those of the list, and the table says so"
)
TestPim6RoutemapClauses.exit_cleanly()
