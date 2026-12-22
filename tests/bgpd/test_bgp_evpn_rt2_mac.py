# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnRt2Mac(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_rt2_mac"


for ip in ("no address", "192.0.2.10", "2001:db8::10"):
    for mac in (
        "00:00:00:00:00:00",
        "01:00:5e:00:00:05",
        "33:33:00:00:00:01",
        "ff:ff:ff:ff:ff:ff",
    ):
        for what in (
            "the UPDATE is taken",
            "not stored",
            "the withdrawal is taken",
            "the routes beside it are stored",
            "not stored beside others",
            "all withdrawn",
            "no malformed route is counted",
        ):
            TestBgpEvpnRt2Mac.okfail("%s with %s, %s:" % (mac, ip, what))
for mac in ("00:00:00:00:00:01", "02:00:00:00:00:00", "fe:ff:ff:ff:ff:ff"):
    TestBgpEvpnRt2Mac.okfail("%s, stored:" % mac)
    TestBgpEvpnRt2Mac.okfail("%s, withdrawn:" % mac)
TestBgpEvpnRt2Mac.onesimple("end.")
