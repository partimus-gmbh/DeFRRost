# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpIgpMetric(frrtest.TestMultiOut):
    program = "./test_bgp_igp_metric"


# the cases of test_bgp_igp_metric.c, in the order it runs them
CASES = [
    "two EVPN prefix routes, the metric to one VTEP changes",
    "a gateway IP nearer than a VTEP, the metric to the VTEP of its route changes",
    "the only path of a tenant's prefix has an AIGP metric, the metric to its VTEP changes",
    "a VPN copy with a color, its policy has a longer way than its source",
    "two imported VPN routes with an AIGP metric",
    "an export policy sets the AIGP metric to the IGP metric",
]

for case in CASES:
    TestBgpIgpMetric.okfail(case)
