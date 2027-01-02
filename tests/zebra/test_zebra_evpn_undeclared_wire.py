# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnUndeclaredWire(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_undeclared_wire"


# The checks in the order the program prints them.
for check in [
    "a look without a domain leaves nothing allocated",
    "behind the first look there is room for the VNIs that wait, and no more",
    "behind the second look there is room for the logged VNIs, and no more",
    "behind a look that finds all of them declared nothing is allocated",
    "the copy for a read has no room for VNIs that are not in the list",
    "a read gives each device of a VNI once, in order, and none of the next VNI",
    "the blocks that run are counted",
    "a step to the next device does not depend on how many there are",
    "the devices of one VNI are read in steps that grow with their number only",
    "the one device of the next VNI is its first and its last",
]:
    TestZebraEvpnUndeclaredWire.okfail(check)
