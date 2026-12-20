# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestVrfInfo(frrtest.TestMultiOut):
    program = "./test_vrf_info"


TestVrfInfo.okfail("info: a live VRF's data finds its VRF")
TestVrfInfo.okfail("info: the data a deleted VRF held finds nothing")
TestVrfInfo.okfail("info: a VRF kept by its configuration without an ID is found")
TestVrfInfo.okfail("info: a VRF with an ID and no name is found")
TestVrfInfo.okfail("info: a VRF in neither list finds nothing, its data alive")
TestVrfInfo.okfail("info: no data finds nothing")
