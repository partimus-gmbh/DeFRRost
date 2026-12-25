# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientRedistVrf(frrtest.TestMultiOut):
    program = "./test_zclient_redist_vrf"


# The lines are matched in the order the program prints them.
for line in (
    "the first VRF's registration is sent",
    "the second VRF's registration of the same number is sent",
    "both VRFs are registered",
    "a registration given again sends nothing and adds no entry",
    "the store keeps one entry per VRF and number",
    "the removal is sent for its VRF only",
    "the other VRF stays registered",
    "table-direct is registered for both VRFs",
    "the registration of a VRF sends its OSPF instance",
    "the registration of a VRF sends its table-direct",
    "the registration of a VRF sends no other VRF's",
    "the default VRF's registration sends none of the other VRFs'",
    "the deregistration of a VRF takes back its own only",
    "the end of a VRF takes its numbered entries",
    "the end of a VRF leaves the other VRF's entries",
    "the client's own protocol stays marked",
    "the end of the last VRF leaves no list",
):
    TestZclientRedistVrf.okfail(line)
