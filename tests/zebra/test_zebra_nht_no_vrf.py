# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraNhtNoVrf(frrtest.TestMultiOut):
    program = "./test_zebra_nht_no_vrf"


# the cases of test_zebra_nht_no_vrf.c, in the order it runs them
CASES = [
    "an unregister for a VRF id zebra does not have draws no error reply",
    "an unregister for a VRF id zebra does not have counts no error",
    "a register for a VRF id zebra does not have draws the error reply",
    "a register for a VRF id zebra does not have counts an error",
]

for case in CASES:
    TestZebraNhtNoVrf.okfail(case)
