# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnDfWord(frrtest.TestMultiOut):
    program = "./test_evpn_df_word"


# The lines are matched in the order the program prints them.
for line in (
    "role: without a word nothing is let out but in LACP bypass",
    "extent: no EVI, none, some and all are four answers",
    "read: a packet that waits is not parsed, and a time is reached",
    "planted: all that is read counts as parsed",
    "planted: the mark is passed with the first packet",
    "planted: only an empty queue is parsed",
    "work: an EVI waits for the routes of its 3 s, and for no later one",
    "planted: each question without an answer keeps an EVI closed",
    "planted: a question that was asked behind the 3 s is a later route's",
    "planted: a route counts when it is parsed",
    "work: so does one of a single-active segment",
    "other mode: open waits where no other node is known",
    "other mode: open waits beside another node",
    "other mode: what closes is said at once",
    "single-active: what closes waits for nothing",
    "single-active: what opens waits for all",
    "single-active: nothing is said of what the new zebra has not told",
    "told again: the same life has the word that was said",
    "told again: another life has none",
    "a word is another one once",
    "the next count is another word",
    "the same count of another session is another word",
    "planted: the number of a word is not asked for",
    "planted: a port that goes down keeps the words",
    "planted: an EVI that is ready again keeps its number",
    "planted: an EVI that bgpd was not told of takes a word",
    "planted: a held word is replaced before bgpd's table is complete",
    "planted: a word is said while the pass of the RDs is due",
    "planted: the end of the restart does not wait for the held words",
    "planted: bgpd's half ends and the word stays",
    "planted: only a word of this bgpd is taken back",
    "planted: a word is said of what the new zebra has not told",
    "planted: a new life counts as told",
    "planted: each word waits for the hold and the 3 s again",
    "planted: zebra tells what it holds before it has read what waits",
    "planted: a new zebra gets the word without the peer in front",
    "planted: the 3 s begin before the own route may leave",
    "planted: this node opens before the routes of the peers are imported",
    "planted: a life that waited for the hold waits for no import",
    "planted: the pass forgets an EVI it could not tell",
    "planted: a peer whose routes are not selected yet does not count",
    "planted: the end of the hold asks for no pass",
    "planted: a forwarder with a peer is kept too",
    "planted: what zebra did not read of the session does not count",
    "planted: bgpd says alone before it heard its neighbors",
    "planted: a word that waits leaves the one before, alone, at zebra",
    "planted: a kept word outlives a second session that said nothing",
    "planted: a kept word is replaced by the first answer of a new bgpd",
    "planted: a kept word stays when the new bgpd knows a peer",
    "planted: a kept word has no end of its own",
    "planted: bgpd takes a word for kept that its own replaced",
    "planted: a node that is alone closes until its route is out again",
    "planted: a node that returns goes on beside a peer that it knows",
    "planted: a node that returns opens a life that had no word",
    "planted: a return that ends without the route asks for no pass",
    "planted: an EVI opens when its 3 s are over, whatever was received",
    "planted: bgpd says alone when the End-of-RIB is read",
    "planted: work that does not end keeps an EVI closed for good",
    "planted: single-active: a life that waited for the hold opens at once",
    "planted: single-active: only the beginning of the segment has a wait",
    "planted: single-active: this node opens before the first routes",
    "planted: single-active: what closes waits as what opens does",
    "planted: single-active: what opened stays over a graceful restart of bgpd",
    "planted: single-active: a word of a session that ended opens",
):
    TestEvpnDfWord.okfail(line)
TestEvpnDfWord.exit_cleanly()
