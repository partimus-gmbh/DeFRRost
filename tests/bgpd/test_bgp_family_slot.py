# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpFamilySlot(frrtest.TestMultiOut):
    program = "./test_bgp_family_slot"


for case in (
    "a wire family has a RIB and a slot",
    "the neighbor's family is found from the RIB and from the slot",
    "the own slot of a disabled family is about that family",
):
    TestBgpFamilySlot.okfail(case)
