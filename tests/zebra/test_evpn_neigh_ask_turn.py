# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNeighAskTurn(frrtest.TestMultiOut):
    program = "./test_evpn_neigh_ask_turn"


TestEvpnNeighAskTurn.okfail("a question is neither lost nor taken for another one")
TestEvpnNeighAskTurn.okfail("behind the hold time a question decides")
TestEvpnNeighAskTurn.okfail("fault is found: a failed operation forgets the question")
TestEvpnNeighAskTurn.okfail("fault is found: an older question decides")
TestEvpnNeighAskTurn.okfail("fault is found: a result has no number")
TestEvpnNeighAskTurn.okfail("fault is found: a deleted row leaves the own word")
TestEvpnNeighAskTurn.okfail("fault is found: an answer leaves the word held")
TestEvpnNeighAskTurn.okfail("fault is found: an answer leaves the word of a peer held")
TestEvpnNeighAskTurn.okfail("fault is found: a question that is out has no limit")
TestEvpnNeighAskTurn.okfail(
    "the kernel gets no more questions than the pace has, and each host is asked"
)
TestEvpnNeighAskTurn.okfail("fault is found: a turn is free at once")
TestEvpnNeighAskTurn.okfail("fault is found: a late operation has no place")
TestEvpnNeighAskTurn.okfail("fault is found: a word of the host frees the place")
TestEvpnNeighAskTurn.okfail("fault is found: a lost end stops the asking")
