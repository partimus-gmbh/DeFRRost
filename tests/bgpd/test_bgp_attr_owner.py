# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpAttrOwner(frrtest.TestMultiOut):
    program = "./test_bgp_attr_owner"


CASES = [
    "exclude of an undefined list after a prepend frees no part of the attribute",
]

for case in CASES:
    TestBgpAttrOwner.okfail(case)
