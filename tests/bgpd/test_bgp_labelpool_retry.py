# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_labelpool_retry.c, in the order the program prints them.
class TestBgpLabelpoolRetry(frrtest.TestMultiOut):
    program = "./test_bgp_labelpool_retry"


CASES = [
    "the first connection leaves no used slot without a holder",
    "an empty pool with a request waiting asks for the next chunk",
    "the loss invalidates the old labels at once, then the smallest chunk fits",
    "the chunk of the connection serves the requests made while away",
    "a chunk asked for a request cancelled before it was served goes back",
    "each of eight restarts asks for the labels in use, for no more each time",
    "a grant queued before the loss never arrives after the reconnection",
    "requests before the pool hears of the connection share one chunk",
]

for case in CASES:
    TestBgpLabelpoolRetry.okfail("%s: " % case)
