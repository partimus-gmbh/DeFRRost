# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnLocalDeferred(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_local_deferred"


# The cases in the order the program prints them.
for case in [
    "a MAC",
    "an address",
    "an address on a segment",
    "a static address",
    "a MAC, a slow queue",
    "an address, a slow queue",
    "an address on a segment, a slow queue",
    "a static address, a slow queue",
    "a MAC, behind End-of-RIB",
    "an address, behind End-of-RIB",
    "an address on a segment, behind End-of-RIB",
    "a static address, behind End-of-RIB",
    "a MAC, a slow queue, behind End-of-RIB",
    "an address, a slow queue, behind End-of-RIB",
    "an address on a segment, a slow queue, behind End-of-RIB",
    "a static address, a slow queue, behind End-of-RIB",
]:
    TestBgpEvpnLocalDeferred.okfail(
        "evpn local deferred, every sequence of events of %s" % case
    )
