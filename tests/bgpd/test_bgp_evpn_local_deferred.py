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
    "an address on a segment, a slow queue",
]:
    TestBgpEvpnLocalDeferred.okfail(
        "evpn local deferred, every sequence of events of %s" % case
    )
