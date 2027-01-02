# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestFecLabel(frrtest.TestMultiOut):
    program = "./test_fec_label"


# the cases of test_fec_label.c, in the order it runs them
CASES = [
    "configured against registered: the client's FEC holds the label, the binding then",
    "configured against index-derived: the index's FEC holds the label, moved by the block",
    "configured against configured: neither binding holds the label",
    "registered against index-derived: both hold the label",
    "a waiting binding keeps its client's label, unless a binding holds that one",
    "a binding takes its label in the settle its holder lets it go",
    "a swap of two bindings in one settle, both orders",
    "a rotation of three bindings in one settle, every order",
    "a binding and an index-derived label swap with the block in one settle",
    "every order of up to four events, settled after each and once",
]

for case in CASES:
    TestFecLabel.okfail(case)
