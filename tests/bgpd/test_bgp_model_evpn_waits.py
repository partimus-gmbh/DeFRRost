# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnWaits(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_waits"


# The cases in the order the program prints them.
for case in [
    "every commit is taken",
    "but for one that gives a BGP another AS",
    "bgpd holds what a bgpd that starts with the tree holds",
    "a setting is applied where the BGP and the domain are there",
    "a setting that waits changes nothing in bgpd",
    "the empty configuration",
]:
    TestBgpModelEvpnWaits.okfail(case)
