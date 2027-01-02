# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseNextHopSet(frrtest.TestMultiOut):
    program = "./test_bgp_clause_next_hop_set"


TestBgpClauseNextHopSet.okfail("each word, alone and behind each other one")
TestBgpClauseNextHopSet.okfail("self in the family and the length of the session")
TestBgpClauseNextHopSet.okfail("the label of a VPN route stays")
