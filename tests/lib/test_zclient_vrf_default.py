# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientVrfDefault(frrtest.TestMultiOut):
    program = "./test_zclient_vrf_default"


# The lines are matched in the order the program prints them.
for line in (
    "an announced VRF is created under its id and name",
    "VRF 0 announced with another name keeps the name default",
    "VRF 0 announced with another name makes no VRF of that name",
    "VRF 0 announced with a configured VRF's name leaves that VRF without an id",
    "VRF 0 announced with a configured VRF's name keeps the default VRF",
    "the name default announced with another id leaves the default VRF at 0",
    "vrf_update() refuses the name default with another id",
    "vrf_update() of VRF 0 with another name keeps the name default",
    "the delete of an unknown number ends no VRF",
    "the second delete of a number ends no VRF",
):
    TestZclientVrfDefault.okfail(line)
