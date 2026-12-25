# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraTables(frrtest.TestMultiOut):
    program = "./test_zebra_tables"


TestZebraTables.okfail("every entry and path names a node")
TestZebraTables.okfail("the tables fit the schema")
TestZebraTables.okfail("the configuration paths hold what they need")
TestZebraTables.okfail(
    "every state of the root list and of frr-services zebra answers is read"
)
