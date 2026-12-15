# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestLabelChunks(frrtest.TestMultiOut):
    program = "./test_label_chunks"


# the cases of test_label_chunks.c, in the order it runs them
CASES = [
    "a block over a held chunk: the hole after it once, then no room",
    "a chunk across the lower end of the block",
    "a chunk across the upper end of the block",
    "chunks across both ends of the block",
    "a block of one label",
    "a full block",
    "an exact fit at the lower end of the block",
    "an exact fit at the upper end of the block",
    "a release in the middle of the block",
    "a specific chunk over a dynamic one given after a higher chunk is refused",
    "a specific chunk over a held one is refused",
    "the free range search over every layout of a small label space",
]

for case in CASES:
    TestLabelChunks.okfail(case)
