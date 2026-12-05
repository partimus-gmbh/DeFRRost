# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnClaims(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_claims"


# the cases of test_bgp_model_evpn_claims.c, in the order it runs them
CASES = [
    "two bridge domains claim their auto indexes",
    "a swap of two auto indexes in one commit: both claims hold",
    "a dynamic holder gets an index",
    "an index another holder has blocks the claim",
    "the holder releases the index: the blocked object claims it",
]

for case in CASES:
    TestBgpModelEvpnClaims.okfail(case)
