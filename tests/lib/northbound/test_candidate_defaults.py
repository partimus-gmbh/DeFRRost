# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestCandidateDefaults(frrtest.TestMultiOut):
    program = "./test_candidate_defaults"


CASES = [
    "the modules have their nodes edited",
    "a few edits leave a default to the validation",
    "the validation makes the same tree with the pass and without",
]

for case in CASES:
    TestCandidateDefaults.okfail(case)
