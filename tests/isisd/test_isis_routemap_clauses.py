# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisRoutemapClauses(frrtest.TestMultiOut):
    program = "./test_isis_routemap_clauses"


TestIsisRoutemapClauses.okfail(
    "a clause of the other family is false, one with an empty list too"
)
TestIsisRoutemapClauses.okfail("set metric 5 sets 5")
TestIsisRoutemapClauses.okfail("set metric +5 does not set 5")
TestIsisRoutemapClauses.okfail("set metric -5 does not set anything")
TestIsisRoutemapClauses.okfail(
    "the values that each rule takes are those of the list, and the table says so"
)
TestIsisRoutemapClauses.exit_cleanly()
