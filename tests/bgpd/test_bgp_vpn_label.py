# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_vpn_label.c, in the order the program prints them.
class TestBgpVpnLabel(frrtest.TestMultiOut):
    program = "./test_bgp_vpn_label"


CASES = [
    "one range for a label of both families of an instance",
    "a value another instance holds waits and is handed over",
    "a refused range is asked for again while zebra stays",
    "the label manager away: its connection asks",
    "an automatic label set to its own number by hand",
    "a per-next-hop policy gives its fallback per-VRF label back",
    "a per-next-hop policy cancels its fallback request in flight",
    "a label granted while the VRF device came back with another ID",
]

for case in CASES:
    TestBgpVpnLabel.okfail("%s: " % case)
