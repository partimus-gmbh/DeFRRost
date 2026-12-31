# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRedistEnds(frrtest.TestMultiOut):
    program = "./test_zebra_redist_ends"


for case in (
    "one in front of the end of the hold and one behind it",
    "the same registration twice within the hold",
    "every end goes out once, none before the hold is over",
    "every sequence of events ran",
):
    TestZebraRedistEnds.okfail(case)

TestZebraRedistEnds.exit_cleanly()
