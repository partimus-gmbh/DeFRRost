# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_labelpool_retry.c, in the order the program prints them.
class TestBgpLabelpoolRetry(frrtest.TestMultiOut):
    program = "./test_bgp_labelpool_retry"


CASES = [
    "an empty pool with a request waiting asks for the next chunk",
    "a reconnection invalidates the old labels, then the smallest chunk fits",
    "the chunk of the connection serves the requests made while away",
    "a chunk asked for a request cancelled before it was served goes back",
    "a grant queued before zebra went is not delivered while it is away",
    "a chunk given before the pool hears of the connection is kept",
]

for case in CASES:
    TestBgpLabelpoolRetry.okfail("%s: " % case)
