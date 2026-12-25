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
):
    TestEvpnDfOwn.okfail(line)
