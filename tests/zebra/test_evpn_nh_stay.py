# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnNhStay(frrtest.TestMultiOut):
    program = "./test_evpn_nh_stay"


# the checks of the program, in the order it runs them
CASES = [
    "every order of 7 events",
    "fault, no time runs",
    "fault, the keep-time alone",
    "fault, a user does not end the time",
    "fault, a user is not counted",
    "fault, the first that leaves starts the time",
    "fault, a running time follows the keep-time",
    "fault, over a second early",
    "fault, over a second late",
    "fault, never over",
    "fault, a found one counts from the look on",
    "fault, a found one goes at once",
    "fault, a found one that is used waits",
    "fault, a found one does not hear of the configuration",
    "fault, a device that is down starts the time",
    "fault, the time outlives the device",
    "fault, the device takes one that is used",
    "fault, the end is not said",
    "fault, the end of the time is not said",
]

for case in CASES:
    TestEvpnNhStay.okfail(case)
