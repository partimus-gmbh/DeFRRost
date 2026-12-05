# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnFull(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_full"


# the cases of test_zebra_evpn_full.c, in the order it runs them
CASES = [
    "a request after the read sent its adds: one more read, both DONEs after it",
    "a request received before the read sent its adds joins it",
    "a request with no read running starts one",
    "a request while a read for another client runs: one more read",
    "a request during the extra read: one more read again",
    "the requests kept while EVPN was off join the read when it goes on",
    "EVPN off while a read runs: the waiting requests parked",
    "the client of the running read goes: its requests go",
]

for case in CASES:
    TestZebraEvpnFull.okfail(case)
