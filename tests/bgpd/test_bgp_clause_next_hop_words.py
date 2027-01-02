# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseNextHopWords(frrtest.TestMultiOut):
    program = "./test_bgp_clause_next_hop_words"


TestBgpClauseNextHopWords.okfail("an IPv4 address behind an IPv6 one")
TestBgpClauseNextHopWords.okfail("an IPv4 address ends the preference among IPv6 ones")
TestBgpClauseNextHopWords.okfail("one word says what it gives")
TestBgpClauseNextHopWords.okfail("two words")
TestBgpClauseNextHopWords.okfail("three words")
