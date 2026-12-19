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
    "one commit, the configured RD on the higher VNI: the automatic RD holds the index",
    "one commit, the configured RD on the lower VNI: the automatic RD holds the index",
    "a configured RD alone holds the index of its RD",
    "an automatic RD takes its index from the configured RD that held it",
    "the automatic RD moves on: the configured RD holds the index again",
    "tenant: the same tree keeps the bridge domain",
    "tenant: a change of only the type of its tenant keeps the bridge domain",
    "tenant: another tenant is a new owner",
    "tenant: a tenant set on a pure layer 2 bridge domain is a new owner",
    "tenant: a tenant unset is a new owner",
    "tenant: a pure layer 2 bridge domain stays one",
    "tenant: a new Linux VRF of its tenant is a new owner",
    "tenant: a Linux VRF of another tenant is no change of it",
    "tenant: a commit makes bd100 with its tenant RED",
    "tenant: a commit that moves bd100 to BLUE makes it again with BLUE",
    "tenant: a commit that unsets its tenant makes it again without one",
    "tenant: a commit that sets its tenant again makes it again with RED",
]

for case in CASES:
    TestBgpModelEvpnClaims.okfail(case)
