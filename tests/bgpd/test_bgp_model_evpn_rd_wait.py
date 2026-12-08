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
    "a second ES fragment holds another index",
    "the RD edited onto the second fragment's index: blocked",
    "the router-id moves the RD off every index: no conflict",
    "a bridge domain whose RD uses no index waits for none: the release wakes nobody",
    "a configured RD that is router-id:index reserves and claims it",
    "with every other index held, a holder waits for any index",
    "the router-id moves the RD off its index: it is reserved no longer, the waiter gets it",
    "a test holder holds index 40",
    "the IP-VRF whose index another holder has holds no RD",
    "granted, before the retry: the IP-VRF holds the index, not yet an RD",
    "after the retry the IP-VRF holds its RD, derived from the index",
    "the default instance without an IP-VRF shows that none is declared",
]

for case in CASES:
    TestBgpModelEvpnRdWait.okfail(case)
