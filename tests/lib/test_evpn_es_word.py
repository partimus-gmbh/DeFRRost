# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

os.environ["EVPN_ES_WORD_TABLE"] = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "test_evpn_es_word.tbl"
)


class TestEvpnEsWord(frrtest.TestMultiOut):
    program = "./test_evpn_es_word"


for line in (
    "every segment of up to four nodes: the frames go to the node of the table",
    "that node leaves the segment: they go to the one behind it at once",
    "each row of the table was asked",
    "the order of the nodes plays no part",
    "a word takes the place of the one before",
    "nobody says a bit: there is no word",
    "closed nodes are named beside a second name alone",
    "as many closed nodes as a message can name: all hosts to the backup",
    "one more: there is no word",
    "another closed node is another word",
    "a word that was cleared is none",
    "why frames go to a node",
    "the rows that the topotests ask",
):
    TestEvpnEsWord.okfail(line)
