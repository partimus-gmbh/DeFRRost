# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnFdbLook(frrtest.TestMultiOut):
    program = "./test_evpn_fdb_look"


# the checks of the program, in the order it runs them
CASES = [
    "heard: every row over everything that was sent",
    "heard: every row of a device over every wish",
    "look: every event in every state",
    "look: every state that can be reached",
    "look: every order of six events",
    "left: every order of six events",
    "fault: an echo rings",
    "fault: a delete of an own row is dropped",
    "fault: an unmarked row rings",
    "fault: a leftover rings in the start",
    "fault: a MAC that is known waits for the start",
    "fault: a key that is not EVPN's rings",
    "fault: one half rings alone",
    "fault: a row over that of an access port is dropped",
    "fault: the message has no path of its own",
    "fault: the message has no state of its own",
    "fault: somebody's word ends the start",
    "fault: the look ends with its first read",
    "fault: a failed read is taken for a whole one",
    "fault: nobody hears who asks during a read",
    "fault: nobody hears who asks in a pause",
    "fault: nobody hears who asks behind the end",
    "fault: what a read found is lost",
    "fault: what the read before found counts again",
    "fault: the look goes on while it finds",
    "fault: who asks shortens the pause",
    "fault: the stop does not end the look",
    "fault: a place that is new asks for no read",
    "fault: a place that is known asks again",
]

for case in CASES:
    TestEvpnFdbLook.okfail(case)
