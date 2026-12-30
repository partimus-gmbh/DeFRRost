# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRnhKey(frrtest.TestMultiOut):
    program = "./test_zebra_rnh_key"


# the cases of test_zebra_rnh_key.c, in the order it runs them
CASES = [
    "four questions of a session are four registrations, in every order",
    "every four messages of two sessions leave the questions still asked",
    "every four messages of two sessions of one protocol leave the questions still asked",
    "every four messages of two sessions evaluate the prefix as one registration each does",
    "a register repeated at once has the new id and one answer",
    "a register repeated at once beside another question has the new id and one answer",
    "a second session of a protocol with the same question has its own registration",
    "a second session of a protocol with another question has its own registration",
    "the close of a daemon's old session leaves the new session's registration",
    "the close of one session of a daemon ends the registrations of both",
    "a session whose protocol is rewritten finds its registration",
    "the label mark of a question's route is cleared",
    "the label marks of the routes of two questions are cleared",
    "a denied next hop stays denied at a repeated register",
    "a denied next hop is denied for each question",
    "a permitted next hop stays permitted at a repeated register",
    "a permitted next hop is permitted for each question",
    "a next hop without a route-map has an answer at a repeated register",
    "a next hop without a route-map has an answer for each question",
    "a route-map of another protocol denies nothing",
    "a next hop follows the filter that comes, changes and goes",
    "a next hop of multicast routing follows the filter that comes, changes and goes",
    "a register of the question not asked last answers each question of the session",
    "a register of the question not asked last reaches the other registrations",
    "a repeated register reaches no other registration",
    "a register after an unregister evaluates the whole prefix",
    "a route-map changed unseen filters the next answer",
    "a route-map changed unseen filters the question not asked",
    "a register of the question not asked last installs a waiting pseudowire",
    "a route's changes reach another protocol and a pseudowire once each",
    "a route's changes reach each question of a session once",
    "the result of a replaced route says nothing of its successor",
    "a route in place of another is told when it is in the kernel",
    "a register while a route is replaced has its answer with the result",
    "a register while the only route fails has its answer with the result",
    "a replacement that fails is no route",
    "a covering route is not told while the route is replaced",
    "a route that goes while the dataplane has it is no route",
    "the node of the last answer goes while a covering route is with the dataplane",
    "a session ends while its question has no answer yet",
    "an entry that is replaced answers until the RIB looks",
    "an entry that is taken back answers until the RIB looks",
    "no route is said at once when nothing is with the dataplane",
]

for case in CASES:
    TestZebraRnhKey.okfail(case)
