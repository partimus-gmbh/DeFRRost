# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestRedistZapi(frrtest.TestMultiOut):
    program = "./test_redist_zapi"


for case in (
    "the last end of a VRF and family alone, and once",
    "the daemon has what zebra has and what it asked for",
    "every sequence of events ran",
):
    TestRedistZapi.okfail(case)

TestRedistZapi.exit_cleanly()
