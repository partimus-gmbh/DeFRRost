# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnConsumer(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_consumer"


for case in [
    "the word of every node with two devices",
    "a device and a vrf that are as before ask for nothing",
    "every sequence of events",
    "a device replaced under its index counts as the same",
    "the first of two devices is taken",
    "the next hops of the number before stay",
    "another MAC of the device writes nothing",
    "another address of the device is no reason to look",
    "a device that is left keeps its neighbors",
    "routes in front of the VRF's number hold nothing",
    "nobody hears that the kernel dropped a neighbor",
]:
    TestZebraEvpnConsumer.okfail(case)
