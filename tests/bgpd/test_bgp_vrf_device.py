# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVrfDevice(frrtest.TestMultiOut):
    program = "./test_bgp_vrf_device"


for case in [
    "a commit without the device: RED has no route of its own",
    "that waits for the RIB: none either",
    "a connected route of zebra without the device: none either",
    "the device comes: RED has its networks and aggregates",
    "the device goes: they are gone",
    "it is back under another number: they are back",
    "vrf default and the view have their networks all the while",
    "every order of three events, the device there at first",
    "every order of three events, no device at first",
    "a route of a peer: RED has the aggregate over it",
    "the device goes, the route stays a while: no aggregate",
    "the aggregate configured again without the device: none",
    "the device is back and the route still there: the aggregate is back",
    "the route goes too: no aggregate",
    "a network under an RD without the device: no route",
    "the device comes: its route is there",
    "the device goes: no route",
    "it is back under another number: the route is back",
]:
    TestBgpVrfDevice.okfail(case)
TestBgpVrfDevice.exit_cleanly()
