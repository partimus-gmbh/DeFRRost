# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtStage(frrtest.TestMultiOut):
    program = "./test_mgmt_stage"


# The checks of test_mgmt_stage.c, in the order the program prints them.
CHECKS = [
    "the dispatch as the table says",
    "the step after a handler as the table says",
    "no decision commits or flushes",
    "a deferred, refused or direct-block line is never run",
    "only a matched line that is not run is recorded",
    "a deferred line never edits",
    "a model line never goes direct",
    "a refused, unmatched or sticky line refuses",
    "a handler that ran where it must not refuses, its result unread",
    "only a success continues",
    "a refusal has a reason the load hears",
    "the direct depth changes only with a direct line and never below zero",
    "the end refuses an open direct block and a sticky flag",
    "an accepted stream ends balanced",
    "what an accepted line wrote goes into the outcome, nothing else does",
]

for check in CHECKS:
    TestMgmtStage.okfail("staging, %s: " % check)
