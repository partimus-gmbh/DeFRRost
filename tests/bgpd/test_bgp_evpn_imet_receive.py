# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnImetReceive(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_imet_receive"


TestBgpEvpnImetReceive.okfail("originator 0.0.0.0: the UPDATE is taken:")
TestBgpEvpnImetReceive.okfail("originator 0.0.0.0: the route is not stored:")
TestBgpEvpnImetReceive.okfail("originator 0.0.0.0: no malformed route is counted:")
TestBgpEvpnImetReceive.okfail("originator 0.0.0.0: the withdrawal is taken:")
TestBgpEvpnImetReceive.okfail("originator 192.0.2.2: stored:")
TestBgpEvpnImetReceive.okfail("originator 192.0.2.2: withdrawn:")
TestBgpEvpnImetReceive.okfail(
    "originator 0.0.0.0 before 192.0.2.2: the second is stored:"
)
TestBgpEvpnImetReceive.okfail(
    "originator 0.0.0.0 before 192.0.2.2: the first is not stored:"
)
TestBgpEvpnImetReceive.okfail("originator 0.0.0.0 before 192.0.2.2: withdrawn:")
TestBgpEvpnImetReceive.okfail("originator ::: the UPDATE is taken:")
TestBgpEvpnImetReceive.okfail("originator ::: the route is not stored:")
TestBgpEvpnImetReceive.okfail("originator ::: no malformed route is counted:")
TestBgpEvpnImetReceive.okfail("originator ::: the withdrawal is taken:")
TestBgpEvpnImetReceive.okfail("originator 2001:db8::2: stored:")
TestBgpEvpnImetReceive.okfail("originator 2001:db8::2: withdrawn:")
TestBgpEvpnImetReceive.okfail("originator :: before 2001:db8::2: the second is stored:")
TestBgpEvpnImetReceive.okfail(
    "originator :: before 2001:db8::2: the first is not stored:"
)
TestBgpEvpnImetReceive.okfail("originator :: before 2001:db8::2: withdrawn:")
TestBgpEvpnImetReceive.onesimple("end.")
