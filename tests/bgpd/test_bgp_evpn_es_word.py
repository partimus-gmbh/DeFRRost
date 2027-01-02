# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsWord(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_word"


for line in (
    "each kept word is that of the routes of now",
    "zebra has the kept words",
    "the hosts were asked behind the last word",
    "a word that is another one waits for a turn",
    "what waits is in the queue, or for the session",
    "the turns end, and nothing waits behind them",
    "the turn is in the queue once",
    "no message behind one that was not taken at once",
    "zebra is told of no word it does not have and that names nobody",
    "the end is said when nothing waits",
    "the same routes again: nothing waits",
    "attributes without a bit are another word than none",
    "shown: the lowest of two that say they are primary",
    "shown: the bit of a node goes, the word is as before",
    "shown: the one that says it is primary",
    "shown: the last primary goes, and then the reporter",
    "shown: the first primary comes, no word is kept before it",
    "shown: the segment is single-active again",
    "many bridge domains of another tenant: one turn, no message",
    "bridge domains end with their marks",
    "the turn that finds nothing says the end",
    "a route without a segment is not asked",
    "received routes: each once, in turns, and none that ended",
    "everything ends",
):
    TestBgpEvpnEsWord.okfail(line)
