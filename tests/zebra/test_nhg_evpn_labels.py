# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNhgEvpnLabels(frrtest.TestMultiOut):
    program = "./test_nhg_evpn_labels"


# the cases of test_nhg_evpn_labels.c, in the order it runs them
CASES = [
    "no label: not an EVPN list, nothing changed",
    "no label, the route's VRF without an L3VNI: nothing changed",
    "MPLS labels: not an EVPN list, the labels stay",
    "the first nexthop without a label decides: not an EVPN list",
    "every label the VRF's L3VNI: removed, the route changed",
    "a label of another VNI: downstream VNI, every label stays",
    "a label in a VRF without an L3VNI: downstream VNI, the label stays",
]

for case in CASES:
    TestNhgEvpnLabels.okfail(case)
