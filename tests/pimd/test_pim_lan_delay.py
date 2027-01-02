# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimLanDelay(frrtest.TestMultiOut):
    program = "./test_pim_lan_delay"


for case in (
    "neighbors that say one thing",
    "a neighbor that says something else later",
    "this router says less than some",
    "this router says more than each neighbor",
    "this router and neighbors that say something else later",
    "a neighbor that starts again",
    "the wait of each router covers the Join of each other one",
):
    TestPimLanDelay.okfail(case)
