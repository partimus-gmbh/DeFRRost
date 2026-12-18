# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRibIter(frrtest.TestMultiOut):
    program = "./test_bgp_rib_iter"


# The rules in the order the program prints them, on the VPN RIB (tries),
# then on the EVPN RIB (unique mode).
for mode in ["", "in unique mode, "]:
    for rule in [
        "the walk of the RIB visits what the model's visits, in its order",
        "the release event is due when the model's is",
        "after the walks the RIB holds the RDs the model holds",
        "every lock, hold and table is given back",
    ]:
        TestBgpRibIter.okfail("rib iter, %s%s" % (mode, rule))
