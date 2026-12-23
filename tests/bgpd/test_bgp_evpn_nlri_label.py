# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnNlriLabel(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_nlri_label"


# the cases of test_bgp_evpn_nlri_label.c, in the order it runs them
CASES = [
    "MAC only, 1 label: on the wire",
    "MAC and IPv4 address, 1 label: on the wire",
    "MAC and IPv6 address, 1 label: on the wire",
    "MAC only, 2 labels: on the wire",
    "MAC and IPv4 address, 2 labels: on the wire",
    "MAC and IPv6 address, 2 labels: on the wire",
    "10.2.0.0 with a segment, none in the attributes: on the wire",
    "10.2.0.0 with a segment, another one in the attributes: on the wire",
    "2001:db8:2:: with a segment, none in the attributes: on the wire",
    "2001:db8:2:: with a segment, another one in the attributes: on the wire",
]

for case in CASES:
    TestBgpEvpnNlriLabel.okfail(case)
