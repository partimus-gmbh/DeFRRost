# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestStaticPublisher(frrtest.TestMultiOut):
    program = "./test_static_publisher"


CASES = [
    "e1: 33 configurations collected as the oracle reads them",
    "e1: every ordered pair of 33 configurations touches what the oracle does",
    "phase A: 65536 pairs of placements, each path's record in three states, with and without an orphan",
    "e2: 65536 pairs of placements under 16 pairs of facts project and send as the oracle",
    "transition C: 1728 cases of record, orphans, send and result against the oracle",
    "retry: 97655 sequences of up to seven events",
    "flush: 65536 pairs of placements, each send failing in turn, sent or buffered, then a retry or a delete",
    "resolution: each answer for a gateway zebra resolves in its RIB is sent, no other",
    "reasons: 1920 combinations of facts and paths, 168 active",
    "commit: 8704 commits, 1520 refused as the rule",
    "source tracking: a multicast route's automatic source tracks in unicast",
    "group: 360 owner changes of a table, both orders, each send failing",
    "group: a withdrawal that removes another destination's route has it sent again",
    "e3: every sequence of up to 5 of 21 events keeps the invariants and recovers",
]

for case in CASES:
    TestStaticPublisher.okfail(case)
