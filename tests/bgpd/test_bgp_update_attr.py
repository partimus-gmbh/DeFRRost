# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpUpdateAttr(frrtest.TestMultiOut):
    program = "./test_bgp_update_attr"


SINGLE = [
    "IPv4 unicast",
    "IPv4 labeled unicast",
    "IPv6 labeled unicast",
    "IPv4 VPN",
    "IPv4 flowspec",
    "EVPN",
]
BESIDE = ["IPv6 labeled unicast", "IPv4 VPN", "IPv4 flowspec", "EVPN"]
CASES = [
    (SINGLE, "nothing is taken after the refused first route of an UPDATE"),
    (BESIDE, "beside a refused IPv4 unicast route no freed attributes are read"),
    (SINGLE, "every route has the attributes of its UPDATE"),
    (SINGLE, "every route has the attributes of its UPDATE, Adj-RIB-In kept"),
]

for families, what in CASES:
    for family in families:
        TestBgpUpdateAttr.okfail("%s, %s" % (family, what))
