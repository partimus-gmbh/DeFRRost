# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpNhtDevice(frrtest.TestMultiOut):
    program = "./test_bgp_nht_device"


# the cases of test_bgp_nht_device.c, in the order it runs them
CASES = [
    "every state with every event",
    "every order of the events, by the function alone",
    "a device goes down and comes back, zebra says nothing",
    "every order of a device's events, answers and a new question",
    "a device goes down and comes back under another name",
    "a device is gone, its index comes to another device",
    "a network whose route goes through a device",
    "a labelled VPN route through a device",
    "a neighbor that needs a connected route, its route that does not",
    "a neighbor asks while the device is down",
]

for case in CASES:
    TestBgpNhtDevice.okfail(case)
