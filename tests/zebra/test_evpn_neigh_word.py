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
    "over zebra's row: a host elsewhere",
    "over zebra's row: the host itself, elsewhere",
    "over zebra's row: a host of a peer",
    "every order: a host elsewhere",
    "every order: a host elsewhere, the old one at a segment",
    "every order: the host itself, elsewhere",
    "every order: the host itself, elsewhere, the old one at a segment",
    "every order: a host that a peer of the segment told of",
    "every order: a host that a peer of the segment told of, the old one at a segment",
    "every order: a host elsewhere, over a row of a peer's host",
    "every order: a host elsewhere, over a row of a peer's host at a segment",
    "every order: a host elsewhere, and another program writes",
    "every order: a host elsewhere, the old one at a segment, and another program writes",
    "every order: the host itself, elsewhere, and another program writes",
    "every order: the host itself, elsewhere, the old one at a segment, and another program writes",
    "every order: a host that a peer of the segment told of, and another program writes",
    "every order: a host that a peer of the segment told of, the old one at a segment, and another program writes",
    "every order: a host elsewhere, over a row of a peer's host, and another program writes",
    "every order: a host elsewhere, over a row of a peer's host at a segment, and another program writes",
    "every operation: a host of a peer has the row, reachable",
    "every operation: a host of a peer has the row, stale",
    "every operation: the row is the host's own, reachable",
    "every operation: the row is the host's own, stale",
]

for case in CASES:
    TestEvpnNeighWord.okfail(case)
