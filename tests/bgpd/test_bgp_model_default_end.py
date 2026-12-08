# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelDefaultEnd(frrtest.TestMultiOut):
    program = "./test_bgp_model_default_end"


# the cases of test_bgp_model_default_end.c, in the order it runs them
CASES = [
    "the BGP and the IP-VRF of l3vpn default end in one commit while the L3VNI is held",
    "the AS of l3vpn default changed while the instance runs is refused",
]

for case in CASES:
    TestBgpModelDefaultEnd.okfail(case)
