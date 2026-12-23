# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrWords(frrtest.TestMultiOut):
    program = "./test_bgp_gr_words"


# The cases in the order the program prints them.
for case in [
    "an instance has a record by its mode or by a neighbor",
    "without a connection or a VRF nothing is told and nothing fails",
    "a table waits only behind the record",
    "the mode goes and comes in a wait",
    "a VRF comes back in a wait",
    "a VRF comes back behind the wait",
    "the wait ends while the VRF is away",
    "the connection breaks at the last message",
    "the EVPN instance changes in its wait",
    "a table without an import waits for no other one",
    "a table is complete behind one it names",
    "the import goes in the wait",
    "an import by target waits for no instance that exports nothing",
    "an import by target waits for an instance that exports",
    "two instances that import from each other end",
    "an import by target waits for the EVPN routes with a label",
    "a table is complete behind its routes in the queue",
    "a route that waits stays in front of the word",
    "a table whose routes are held is complete behind them",
    "an instance that ends owes nothing",
]:
    TestBgpGrWords.onesimple("gr words, %s: OK" % case)

TestBgpGrWords.exit_cleanly()
