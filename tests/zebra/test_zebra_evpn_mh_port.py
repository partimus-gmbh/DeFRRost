# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhPort(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_port"


# the checks of test_zebra_evpn_mh_port.c, in the order it runs them
for case in [
    "closed with some open VLANs, every two things",
    "closed as a whole, every two things",
    "all-active with answers that differ, every two things",
    "all-active and not the forwarder, every two things",
    "a kernel that was tested before, every two things",
    "each planted fault is found",
    "VLANs 1, 2000 and 4094, every two things",
    "the VLANs of the port change while zebra asks for them",
    "closed beside a device for one VNI",
    "an earlier zebra had closed the port, its first look is late",
    "an earlier zebra had closed the port, its bond is heard of late",
    "an earlier zebra had closed the port, then another device or segment",
    "somebody deletes a drop again and again",
    "somebody deletes the clsact again and again",
    "somebody deletes the clsact of an all-active port",
]:
    TestZebraEvpnMhPort.okfail(case)

TestZebraEvpnMhPort.exit_cleanly()
