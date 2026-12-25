# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestRmapSetWords(frrtest.TestMultiOut):
    program = "./test_rmap_set_words"


TestRmapSetWords.okfail("set-rule-words")
TestRmapSetWords.okfail("aspath-replace-texts")
