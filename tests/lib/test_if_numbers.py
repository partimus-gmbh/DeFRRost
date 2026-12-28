# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIfNumbers(frrtest.TestMultiOut):
    program = "./test_if_numbers"


CASES = [
    "a few VRFs with an interface each",
    "the VRFs are asked for by this program's function",
    "many VRFs with an interface each",
    "a number asks for one VRF, not for each",
    "a number nobody has asks for none",
    "the sequences come through both kinds of one number twice",
    "after every sequence the answer of a search in each VRF",
    "the same while a VRF loses its number",
]

for case in CASES:
    TestIfNumbers.okfail(case)
