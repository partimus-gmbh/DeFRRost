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
    "two labeled EVPN prefix routes of one RD, the metric to one node changes",
    "a gateway IP nearer than a VTEP, the metric to the VTEP of its route changes",
    "the only path of a tenant's prefix has an AIGP metric, the metric to its VTEP changes",
    "a VPN copy with a color, its policy has a longer way than its source",
    "two imported VPN routes with an AIGP metric",
    "an export policy sets the AIGP metric to the IGP metric",
    "a bridge domain, the metric to one of two next hops changes",
    "a host behind two VTEPs, the metric to the selected one changes",
    "the way to a VTEP is gone: its copies and a segment end in the walk",
    "the way to a restarting VTEP is gone: its paths end in the walk",
    "withdrawn copies wait: their selection in the walk reaps them",
    "the table of a segment, the metric to one of two next hops changes",
    "a network with an import in another tenant, the import check is turned off",
    "the only path of a tenant's prefix, a table map sets its metric to the IGP metric",
]

for case in CASES:
    TestBgpIgpMetric.okfail(case)
