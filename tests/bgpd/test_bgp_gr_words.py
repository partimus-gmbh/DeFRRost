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
    "with neighbors the mode alone gives no record",
    "without a connection or a VRF nothing is told and nothing fails",
    "a tenant follows the EVPN instance",
    "the EVPN instance follows no tenant",
    "a tenant that follows waits for the EVPN routes",
    "the work of the EVPN instance that holds a tenant is shown there",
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
    "what a commit queues goes in front of the word",
    "a table whose routes are held is complete behind them",
    "a neighbor without a wait gets End-of-RIB at once",
    "a neighbor gets End-of-RIB behind the wait",
    "a neighbor that is there before a wait opens",
    "no wait opens in the startup window",
    "End-of-RIB of EVPN goes behind the type 5 routes",
    "a leaked route can be a type 5 route",
    "End-of-RIB of the VPN goes behind the exports",
    "End-of-RIB of EVPN is held with an ES route, that of the VPN is not",
    "a tenant that is deleted holds nothing back",
    "the neighbors of all instances are asked behind the restart",
    "End-of-RIB is configured when all has ended",
    "End-of-RIB goes behind a route that zebra installs",
    "End-of-RIB does not wait for ever for an installation",
    "one time for the installations of a table and of its imports",
    "the time of an installation ends with it, a source has none of it",
    "a time that is over counts for no route of a source that waits",
    "zebra has no table of a view",
    "an instance that ends owes nothing",
    "the end of bgpd leaves zebra its records",
]:
    TestBgpGrWords.onesimple("gr words, %s: OK" % case)

TestBgpGrWords.exit_cleanly()
