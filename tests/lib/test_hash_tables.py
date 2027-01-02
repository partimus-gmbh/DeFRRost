# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestHashTables(frrtest.TestMultiOut):
    program = "./test_hash_tables"


TestHashTables.okfail("tables freed in a random order: the others keep their entries")
TestHashTables.okfail("a table ends at the same cost beside few and beside many")
