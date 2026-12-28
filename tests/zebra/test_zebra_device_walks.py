# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraDeviceWalks(frrtest.TestMultiOut):
    program = "./test_zebra_device_walks"


# the cases of test_zebra_device_walks.c, in the order it runs them
CASES = [
    "the walk over the routes",
    "a message about a bridge",
    "the end of a bridge",
    "the end of a device",
    "the segments, of which there are none",
    "the messages about the devices of one tenant",
    "a device goes down that no route is over",
    "a device goes down that no route is over, until zebra is at rest",
    "a device that is down says so again",
    "routes: each of the kernel's is looked at",
    "routes: no table without a route is walked",
    "routes: one that is back is looked at",
    "routes: the case ran to its end",
    "lost: every route is on the list of its group",
    "lost: a device goes down, and its one route of a hundred is looked at",
    "lost: the lists after that",
    "lost: it says so again, and no route is over it any more",
    "lost: three looks see a route that stays three times and leave no mark",
    "lost: the case ran to its end",
    "VRF ends: the kernel's route stays in the table",
    "VRF ends: the table is not walked once the kernel's route is gone",
    "VRF ends: the kernel's case ran to its end",
    "VRF ends: a static route goes with it",
    "VRF ends: the static case ran to its end",
    "VRF ends: a route of a bgpd that is away goes with it",
    "VRF ends: the BGP case ran to its end",
    "ports: no bridge has the number yet",
    "ports: the bridge comes behind its port",
    "ports: the bridge goes",
    "ports: the bridge is back",
    "ports: the port names another one",
    "ports: a message of the first bridge takes it no more",
    "ports: it left",
    "ports: a port that is gone waits for nothing",
    "ports: the case ran to its end",
    "links: the lower one is gone",
    "links: it is back",
    "links: the upper one went first and is back",
    "links: the case ran to its end",
    "bonds: the member has none",
    "bonds: the case ran to its end",
    "segments: a device with a filter place is known with its bridge",
    "segments: the case ran to its end",
]

for case in CASES:
    TestZebraDeviceWalks.okfail(case)

TestZebraDeviceWalks.onesimple("end.")
