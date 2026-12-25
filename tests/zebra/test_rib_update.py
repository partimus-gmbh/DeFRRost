# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestRibUpdate(frrtest.TestMultiOut):
    program = "./test_rib_update"


# the cases of test_rib_update.c, in the order it runs them
CASES = [
    "the first request schedules a walk of its type",
    "a second request of the same kind schedules none",
    "the waiting walk visits every type when a later request asks for all",
    "nothing waits after the walk ran",
    "two requests of two types: the walk visits both and no other",
    "a cancelled walk leaves nothing waiting",
    "a request after a cancel schedules again",
    "every sequence of up to three requests walks what was asked",
]

for case in CASES:
    TestRibUpdate.okfail(case)
