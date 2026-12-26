# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNeighWord(frrtest.TestMultiOut):
    program = "./test_evpn_neigh_word"


CASES = [
    "the list: a host elsewhere",
    "the list: the host itself, elsewhere",
    "the list: a host of a peer",
    "the answer to a question of zebra's",
    "a host is back over a row that zebra wrote",
    "every order: a host elsewhere",
    "every order: a host elsewhere, the old one at a segment",
    "every order: the host itself, elsewhere",
    "every order: the host itself, elsewhere, from a segment",
    "every order: a host of a peer",
    "every order: a host of a peer, the old one at a segment",
]

for case in CASES:
    TestEvpnNeighWord.okfail(case)
