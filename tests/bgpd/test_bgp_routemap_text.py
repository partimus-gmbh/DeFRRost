# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRoutemapText(frrtest.TestMultiOut):
    program = "./test_bgp_routemap_text"


CASES = [
    "text: every clause that bgpd applies has a sample",
    "text: a commit with every clause is taken",
    "text: each entry has the rule and the text of its clause",
    "text: a commit that exchanges every clause is taken",
    "text: each entry has the rule and the text of its new clause",
    "text: an entry whose clause goes has no rule",
    "refused: a value that the rule cannot have",
    "refused: a text that the rule does not compile",
]

for case in CASES:
    TestBgpRoutemapText.okfail(case)
