# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnConsumer(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_consumer"


for case in [
    "it imports while all of it is there",
    "every sequence of events",
    "a consumer imports without its Linux VRF",
    "the end of the entry leaves the import",
    "the return of the Linux VRF starts nothing",
    "the end leaves the map in front of the routes",
]:
    TestBgpEvpnConsumer.okfail(case)
