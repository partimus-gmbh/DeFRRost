# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os
import frrtest

# the program runs in the build tree, the table is beside this file
os.environ["EVPN_DF_ELECTION_TBL"] = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "test_evpn_df_election.tbl"
)


class TestEvpnDfElection(frrtest.TestMultiOut):
    program = "./test_evpn_df_election"


# The lines are matched in the order the program prints them.
for line in (
    "table elect",
    "table weight",
    "table hear",
    "table say",
    "no member, one member",
    "two modes differ, one that was not heard and this node's own do not",
    "one to three members, every say",
    "one to three members, with and without their routes",
    "one to three members, some or all of which say port mode",
    "four members",
    "two lists give two forwarders with modulo and three members only",
    "no two are open while each route arrives within the wait",
    "each EVI that comes at the beginning of a segment has its wait",
    "a single-active EVI waits for all 3 s behind the end of the one that forwarded",
    "an all-active one does not",
    "planted: ordinals by arrival",
    "planted: the backup of modulo by V + 1",
    "planted: the backup may be the forwarder",
    "planted: IPv6 before IPv4",
    "planted: addresses as text",
    "planted: a member is compared by another address than it announces",
    "planted: each compares the others with itself, not all with each other",
    "planted: a bitmap that differs falls back with a preference",
    "planted: a bitmap that differs does not matter to HRW",
    "planted: an algorithm nobody knows is taken for the preference",
    "planted: do not preempt goes before the preference",
    "planted: AC influenced counts like do not preempt",
    "planted: do not preempt counts with modulo",
    "planted: the weight takes the number of members",
    "planted: of equal weights the higher address wins",
    "planted: a range counts during a fallback",
    "planted: a range turns the lowest preference round",
    "planted: the routes count only when all say AC influenced",
    "planted: one that does not stand has no part in the algorithm",
    "planted: the one that computes takes its own routes for granted",
    "planted: where nobody stands all of them do",
    "planted: the number of the EVI counts in port mode",
    "planted: one that says port mode is enough",
    "planted: the routes count in port mode",
    "planted: a range counts in port mode",
    "planted: the wait of an EVI begins with the ES route",
    "planted: an EVI opens as soon as it stands",
    "planted: the beginning ends 3 s behind the ES route",
    "planted: the beginning ends before there is an EVI",
    "planted: the beginning ends without the EVI that has just come",
    "planted: the beginning ends while zebra still tells what it has",
    "planted: an EVI without routes keeps the beginning open for good",
):
    TestEvpnDfElection.okfail(line)
