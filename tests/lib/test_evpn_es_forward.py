# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnEsForward(frrtest.TestMultiOut):
    program = "./test_evpn_es_forward"


# The lines are matched in the order the program prints them.
for line in (
    "the answer for every set of active members",
    "the member of the group for every set of active members",
    "the second name alone is no other member",
    "the second name alone: all of an all-active segment, else that one",
    "a third node beside the second name is the one other member",
    "a member sends to no only other node that says nothing",
    "one that says single-active is enough, and the last one ends it",
    "the steps from one member to another",
    "single-active: no host names a group with two members",
    "hosts and groups are those of a start in the end state",
    "no host names a group that was not sent or is deleted",
    "no member says single-active: no forwarder, no flag",
    "bgpd and zebra give the same answer",
    "a forwarder counts its hosts and is there while it has one",
    "one message for a group and for a member at most, none if nothing changed",
    "planted: the mode is what the first member says",
    "planted: only an active member's flag counts",
    "planted: the hosts are not asked when the mode changes",
    "planted: a changed flag alone is missed",
    "planted: a new member's flag is written behind the pass",
    "planted: the backup is not taken back when the reporter returns",
    "planted: a group is deleted at its reporter's end",
    "planted: a group is deleted before its hosts leave it",
    "planted: a group is sent behind its first host",
    "planted: a forwarder in an all-active segment",
    "planted: zebra keeps the flag it was told first",
    "planted: the new mode is told with the changed member only",
    "planted: a host moves and its forwarder is not told",
    "planted: a group is sent for each of its hosts",
):
    TestEvpnEsForward.okfail(line)
