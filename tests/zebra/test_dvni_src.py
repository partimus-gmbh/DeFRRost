# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestDvniSrc(frrtest.TestMultiOut):
    program = "./test_dvni_src"


# the cases of test_dvni_src.c, in the order it runs them
CASES = [
    "the route's VRF's L3VNI offers its device: it wins over every other",
    "else the L3VNI of the route's VNI lends its device, also to a VRF with an L3VNI",
    "else the L3VNI of the VRF named for the nexthop, whatever the SVDs",
    "a device without a local address: active, no source",
    "a local address of the other family: active, no source",
    "nothing offered in a VRF with an L3VNI: inactive, the SVDs are not asked",
    "nothing offered in a VRF without an L3VNI: the only SVD",
    "nothing offered, no L3VNI, no SVD: inactive",
    "nothing offered, no L3VNI, several SVDs: inactive, none guessed",
    "an inactive outcome leaves no device of an earlier resolution on the nexthop",
    "an active outcome without a source writes its device and no source",
    "every combination of the facts follows the rule",
]

for case in CASES:
    TestDvniSrc.okfail(case)
