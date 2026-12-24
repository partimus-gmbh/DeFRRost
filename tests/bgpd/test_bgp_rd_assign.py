# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRdAssign(frrtest.TestMultiOut):
    program = "./test_bgp_rd_assign"


# The cases in the order the program prints them.
for case in [
    "an automatic RD wants its number up to 65535",
    "a configured RD wants a number under the router ID alone",
    "of two that want one number the first has it and is named",
    "behind 65535 the search goes on at 1",
    "nothing is left of the pass before",
    "the function answers as its rule written out",
    "no number is given twice",
    "fragments change no answer of the configuration",
    "the order of the array changes no answer of the configuration",
    "a second pass changes nothing",
    "a fragment moves only for the configuration or the owner of the number",
    "a fragment that needs a number gets its start if nobody else owns it",
    "no router ID: only configured RDs are held",
    "a fragment has no number only when all are taken",
    "the order of arrival changes neither the numbers nor who has its start",
    "one arrival moves one other fragment at most",
    "a segment outside of the instance with EVPN has no RD",
    "a segment's table is in the instance zebra named, and that one lives",
    "what is announced is what is held, under its RD now",
]:
    TestBgpRdAssign.okfail("rd assign, %s" % case)

for fault in [
    "fragments keep a number before the configured RDs",
    "a fragment's number is refused to an automatic RD",
    "the array decides between automatic and configured",
    "of one start the displaced fragment is asked first",
    "the start is asked before the number held",
    "a new fragment gets the lowest free number",
    "the search ends at the highest number",
    "address 0 is a router ID",
    "every number held stays, then each searches",
    "starts go before searches, behind every number held",
    "a fragment that gives way searches from 1",
    "an active segment is entitled",
    "a segment told for another instance stays in its table",
    "only the end of the instance with EVPN ends its segments",
    "only the numbers are compared",
    "the walk that withdraws leaves a fragment held",
    "a fragment with a number originates, held or not",
]:
    TestBgpRdAssign.okfail("rd assign, fault found: %s" % fault)
