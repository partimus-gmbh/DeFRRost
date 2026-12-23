# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrDeferred(frrtest.TestMultiOut):
    program = "./test_bgp_gr_deferred"


# The cases in the order the program prints them.
for case in [
    "a table that ends takes its destinations out of the count",
    "a walk over the VNIs selects a full batch",
    "every sequence of events in the IPv4 unicast RIB",
    "every sequence of events in the EVPN table of an RD",
    "every sequence of events in the table of an Ethernet segment",
    "every sequence of events in the MAC table of a VNI",
]:
    TestBgpGrDeferred.okfail("gr deferred, %s" % case)
