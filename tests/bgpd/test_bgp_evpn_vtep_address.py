# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnVtepAddress(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_vtep_address"


for address in [
    "10.0.0.1",
    "192.0.2.255",
    "223.255.255.254",
    "240.0.0.1",
    "2001:db8::1",
    "fd00::1",
]:
    TestBgpEvpnVtepAddress.okfail("%s is taken: " % address)

for address in [
    "0.0.0.0",
    "255.255.255.255",
    "127.0.0.1",
    "127.255.255.254",
    "169.254.1.1",
    "224.0.0.5",
    "239.255.255.255",
    "::",
    "::1",
    "fe80::1",
    "ff02::5",
    "::ffff:10.0.0.1",
    "::ffff:0.0.0.0",
    "::ffff:224.0.0.5",
]:
    TestBgpEvpnVtepAddress.okfail("%s is refused: " % address)
