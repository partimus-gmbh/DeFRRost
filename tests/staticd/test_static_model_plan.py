# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestStaticModelPlan(frrtest.TestMultiOut):
    program = "./test_static_model_plan"


CASES = [
    "tag: three next hops with 5, none and 9 are one set with tag 9",
    "tag: the set without the next hop of 9 has tag 5, the other 9",
    "edges: an unchanged entry has no operation",
    "edges: a route removed removes each next hop",
    "edges: a metric change is one move",
    "edges: a gateway that gets an interface is added, then the old one removed",
    "sets: 2548 entries of the VRF's table, 1174 valid",
    "pairs: every pair of valid entries of the VRF's table",
    "sets: 2548 entries of a kernel table, 1174 valid",
    "pairs: every pair of valid entries of a kernel table",
    "bfd: every pair of 484 entries of two gateways with their monitoring",
]

for case in CASES:
    TestStaticModelPlan.okfail(case)
