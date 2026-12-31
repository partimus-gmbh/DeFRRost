# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpAttrOwner(frrtest.TestMultiOut):
    program = "./test_bgp_attr_owner"


CASES = [
    "exclude of an undefined list after a prepend frees no part of the attribute",
    "a suppress map that prepends gives back the empty AS path it was asked with",
    "a UPA announcement frees the empty list its communities replace",
    "the drop bit counts by the family that the route came in",
    "two attributes with other EVPN flags are not the same one",
]

for case in CASES:
    TestBgpAttrOwner.okfail(case)
