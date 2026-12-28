# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnDfOwn(frrtest.TestMultiOut):
    program = "./test_evpn_df_own"


# The lines are matched in the order the program prints them.
for line in (
    "every state by every fact",
    "two nodes, two events",
    "three nodes, one event",
    "three nodes, two events",
    "one that says the last preference",
    "one that says modulo",
    "the text",
    "planted: taken ends by the end it was taken from alone",
    "planted: a preference that was taken is not to be preempted",
    "planted: what is configured is given up at each look",
    "planted: a node that says another algorithm is in charge",
    "planted: a withdrawal leaves what is said as it was",
    "planted: a route that went for another RD is no return",
    "planted: the first routes of the others are not awaited",
    "planted: a port that comes back waits for nothing",
    "planted: a commit takes a route back that has to know the others",
    "planted: taken stays when the node in charge went",
    "planted: a commit does not end taken",
    "planted: a node that wants to be preempted is in charge",
    "planted: a preference is taken that would win anyway",
    "planted: with ranges only the highest is looked at",
    "planted: the route is not out while a node waits",
    "planted: a node that waits says what is configured",
    "planted: a node that waits says 0 with the lowest preference too",
    "planted: a node that waits is not to be preempted",
    "planted: a node that waits stays out where it would win",
    "planted: with ranges a node that knows nobody is out at once",
    "planted: a node waits though the preferences do not count",
    "planted: a new route goes out while the roles of before stand",
    "planted: a node waits beside one that says the last preference too",
    "planted: a node whose ports may not open yet takes a role",
    "planted: the same where the preferences do not count",
    "planted: a node that nobody heard for a time still has its role",
):
    TestEvpnDfOwn.okfail(line)
