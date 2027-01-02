# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpToldBackStates(frrtest.TestMultiOut):
    program = "./test_bgp_told_back_states"


TestBgpToldBackStates.okfail("the neighbor has what the decision says, in every state")
TestBgpToldBackStates.okfail("a group of a decision inside the commit is seen")
TestBgpToldBackStates.okfail("a comparison by each writer is seen")
TestBgpToldBackStates.okfail("a move that counts as told is seen")
TestBgpToldBackStates.okfail(
    "a first group that leaves the last session's answer is seen"
)
TestBgpToldBackStates.okfail("a table that is owed and not written down is seen")
