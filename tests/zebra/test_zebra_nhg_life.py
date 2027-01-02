# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraNhgLife(frrtest.TestMultiOut):
    program = "./test_zebra_nhg_life"


for case in [
    "each life takes each event as the table says",
    "a member needs its instance, bgpd and a router MAC",
    "routes are told as the table says",
    "routes by an object, a loaded start",
    "routes by an object, an empty start",
    "routes by an object, zebra starts over them",
    "routes with their next hops, a loaded start",
    "routes with their next hops, an empty start",
    "routes with their next hops, zebra starts over them",
    "a member is used without bgpd's hold",
    "a member is used while the instance is down",
    "a route's decision makes the members active",
    "a member that cannot be used leaves the list",
    "a leaf goes while the group is ending, and it keeps it",
    "the routes do not hear that the group can be used or not",
    "routes with the members in them do not hear of another member",
    "bgpd's delete ends the hold at once",
    "bgpd's delete takes the group's word away that waits",
    "the session's end ends the hold at once",
    "the word of a session that ended holds the group",
    "a group that is ending ends though bgpd said it again",
    "a look at a group holds it",
    "a table that moves writes the route undecided",
    "a leaf that comes or goes asks for no look",
    "the instance asks for no look",
    "a leaf that waits is dropped though the session's state is kept",
    "a leaf that waits is taken by a later tenant",
    "a leaf of an earlier session that waits outlives the end",
    "a look does not ask for a refused group again",
]:
    TestZebraNhgLife.okfail(case)
