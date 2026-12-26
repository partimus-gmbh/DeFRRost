# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraDeviceTold(frrtest.TestMultiOut):
    program = "./test_zebra_device_told"


# The lines are matched in the order the program prints them.
for line in (
    "a message that moves a device says the rest too",
    "a device that is held protodown is down for every client",
    "an IPv4 address is asked for until the dataplane takes it",
    "an IPv6 address is asked for until the dataplane takes it",
):
    TestZebraDeviceTold.okfail(line)

TestZebraDeviceTold.onesimple("end.")
