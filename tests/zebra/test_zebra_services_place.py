# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestZebraServicesPlace(frrtest.TestMultiOut):
    program = "./test_zebra_services_place"


for name in (
    "two VLAN devices on a VLAN: the state",
    "two VLAN devices on a VLAN: the SVI",
    "two VLAN devices on a VLAN: the link of router advertisements",
    "two VLAN devices on a VLAN: the instance has the same",
    "one of each",
    "the link of the VXLAN device is in another namespace",
    "the device is leaving the VNI",
    "the device has gone to a bridge that zebra does not know",
    "it is on a bridge without an SVI",
    "it is on no bridge",
    "it has no VLAN",
    "the bridge does not filter",
    "and is down",
    "and is in another VRF",
    "the tenant is not configured",
    "two devices have the VNI",
    "one of them is leaving it",
):
    TestZebraServicesPlace.okfail(name)
