# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtStageTable(frrtest.TestMultiOut):
    program = "./test_mgmt_stage_table"


# The checks of test_mgmt_stage_table.c, in the order the program prints them.
CHECKS = [
    "isis periodic-csnp reads the network type a no-line removed",
    "isis periodic-csnp reads the CSNP interval a no-line removed",
    "isis csnp-interval reads the network type a no-line removed",
]

for check in CHECKS:
    TestMgmtStageTable.okfail("stage table, %s: " % check)
