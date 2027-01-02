# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpAdvLabels(frrtest.TestMultiOut):
    program = "./test_bgp_adv_labels"


# the cases of test_bgp_adv_labels.c, in the order it runs them
CASES = [
    "EVPN: a path that changes behind a queued update changes nothing of it",
    "EVPN: a path replaced with an equal result changes nothing of the queued update",
    "EVPN: a new label below the map is an update of its own",
    "EVPN: a new label without a map is an update of its own",
    "VPN: a new label is an update of its own",
    "labeled unicast: a new local label is an update of its own",
    "labeled unicast: a VNI is never sent as a label",
    "EVPN: the tags and the overlays show each path, a label is no VNI",
]

for case in CASES:
    TestBgpAdvLabels.okfail(case)
