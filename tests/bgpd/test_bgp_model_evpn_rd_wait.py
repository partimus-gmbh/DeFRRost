# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnRdWait(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_rd_wait"


# the cases of test_bgp_model_evpn_rd_wait.c, in the order it runs them
CASES = [
    "an ES fragment holds an index",
    "a configured RD of another router-id claims nothing",
    "the router-id moves the RD onto the fragment's index: blocked",
    "the fragment's release gives the index to the bridge domain, no commit in between",
]

for case in CASES:
    TestBgpModelEvpnRdWait.okfail(case)
