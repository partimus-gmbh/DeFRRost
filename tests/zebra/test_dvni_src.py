# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestDvniSrc(frrtest.TestMultiOut):
    program = "./test_dvni_src"


# the cases of test_dvni_src.c, in the order it runs them
CASES = [
    "a device found: its local address of the remote's family is the source",
    "a device found without a local address: active, no source",
    "a local address of the other family: active, no source",
    "no device found in a VRF with an L3VNI: inactive, the SVDs are not asked",
    "no device found in a VRF without an L3VNI: the only SVD",
    "no device found, no L3VNI, no SVD: inactive",
    "no device found, no L3VNI, several SVDs: inactive, none guessed",
    "every combination of the facts follows the rule",
]

for case in CASES:
    TestDvniSrc.okfail(case)
