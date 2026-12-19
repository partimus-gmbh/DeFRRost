# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrrpTables(frrtest.TestMultiOut):
    program = "./test_vrrp_tables"


TestVrrpTables.okfail("every entry and path names a node")
TestVrrpTables.okfail("the tables fit the schema")
TestVrrpTables.okfail("the configuration paths hold what they need")
