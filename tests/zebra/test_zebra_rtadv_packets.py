# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRtadvPackets(frrtest.TestMultiOut):
    program = "./test_zebra_rtadv_packets"


for name in (
    "few options",
    "many prefixes",
    "many prefixes and others",
    "many routes",
    "a link that takes long packets",
):
    TestZebraRtadvPackets.okfail("%s: all is sent" % name)
    TestZebraRtadvPackets.okfail("%s: in as many packets as it takes" % name)
    TestZebraRtadvPackets.okfail("%s: each packet is counted" % name)
    TestZebraRtadvPackets.okfail("%s: all is sent when it stops" % name)
TestZebraRtadvPackets.okfail("an option that fits into no packet is left out alone")
TestZebraRtadvPackets.okfail(
    "the router of an IRB: behind a packet that does not go out there is no other one"
)
TestZebraRtadvPackets.okfail("and what the first one had is not forgotten")
TestZebraRtadvPackets.okfail("the router of an IRB: all is sent")
TestZebraRtadvPackets.okfail("the router of an IRB: each packet is counted")
TestZebraRtadvPackets.okfail("the router of an IRB: that is one advertisement")
TestZebraRtadvPackets.okfail("the router of an IRB: hosts are told to drop all of it")
