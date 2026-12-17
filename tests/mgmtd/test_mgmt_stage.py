# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtStage(frrtest.TestMultiOut):
    program = "./test_mgmt_stage"


# The checks of test_mgmt_stage.c, in the order the program prints them.
CHECKS = [
    "the step as the table says",
    "no step commits or flushes",
    "a deferred line never edits",
    "a model line never goes direct",
    "a refused, unmatched or sticky line refuses",
    "only a success continues",
    "a refusal has a reason the load hears",
    "the direct depth changes only with a direct line and never below zero",
    "the end refuses an open direct block and a sticky flag",
    "an accepted stream ends balanced",
]

for check in CHECKS:
    TestMgmtStage.okfail("staging, %s: " % check)
