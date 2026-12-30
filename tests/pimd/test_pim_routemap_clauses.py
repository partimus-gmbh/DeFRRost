# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimRoutemapClauses(frrtest.TestMultiOut):
    program = "./test_pim_routemap_clauses"


TestPimRoutemapClauses.okfail("a clause of the daemon's family matches")
TestPimRoutemapClauses.okfail("a clause of the other family is false")
TestPimRoutemapClauses.okfail("a list without an entry matches nothing")
TestPimRoutemapClauses.okfail("the source of a (*,G) is the address zero")
TestPimRoutemapClauses.okfail(
    "the values that each rule takes are those of the list, and the table says so"
)
TestPimRoutemapClauses.exit_cleanly()
