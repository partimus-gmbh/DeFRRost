# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnHandoverWalk(frrtest.TestMultiOut):
    program = "./test_evpn_handover_walk"


# The lines are matched in the order the program prints them.
for line in (
    "the numbers of questions",
    "every two and three paths of a member",
    "a path that names another EVI",
    "a segment, every state and all facts",
    "a port that comes back leaves the segment disabled",
    "planted: a port that comes back ends every reason",
    "a port has its own 3 s",
    "planted: one time for all reasons",
    "a disabled segment waits for a zebra however late",
    "planted: the wait for a closed port ends after 3 s",
    "from all-active to single-active",
    "planted: a route has to say closed that has no room for it",
    "from single-active to all-active",
    "planted: the wait for a closed port ends after 3 s",
    "another mode and disabled at once",
    "planted: the wait for a closed port ends after 3 s",
    "a setting is taken back before anything was announced",
    "a port that is down when zebra ends",
    "planted: the 3 s go on without a zebra",
    "two nodes, one event of any kind",
    "planted: a member whose next hop does not resolve is gone",
    "planted: one that asks is not waited for",
    "planted: one that went is not waited for",
    "planted: each question has the same number",
    "planted: it answers before it is seen closed",
    "planted: it says closed with the word to zebra",
    "planted: it stays open when zebra dropped the word",
    "planted: the first route says closed before a report",
    "planted: a disabled segment is withdrawn at once",
    "planted: a disabled segment is withdrawn after 3 s",
    "a preference turns and turns back, beside a peer slower than a wait",
    "planted: 3 s are enough for a peer that is open",
    "three nodes, a preference turns",
    "a VLAN leaves and comes back",
    "planted: a new EVI does not look for the routes that are there",
    "planted: a VLAN that leaves is told before it is seen closed",
    "a preference turns while zebra restarts",
    "planted: one that says closed is not asked",
    "planted: a report for an older word counts",
    "a VLAN leaves and comes back while zebra restarts",
    "planted: an EVI that a new zebra does not tell of is closed",
    "two nodes start",
    "two EVIs with the same route targets, their routes one by one",
    "planted: all EVIs of a pass ask with one number",
    "two EVIs with the same route targets, and a VLAN leaves",
    "planted: a question does not name its EVI",
    "two reflectors, and one stands",
    "planted: one path of a member counts",
    "an older answer by one path, open by the other",
    "two that lost each other meet, and each elects itself",
    "planted: of two that are open both give way",
    "planted: of two that are open none gives way",
    "a preference by which an SR OS takes over, and it turns back",
    "planted: another preference is announced at once",
    "planted: another preference is announced after 3 s",
    "a preference gives one EVI to an SR OS and one to a node of ours",
    "planted: another preference is announced at once",
    "beside an SR OS, one event of any kind",
):
    TestEvpnHandoverWalk.okfail(line)
