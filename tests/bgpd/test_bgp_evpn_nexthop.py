# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 Robin Christ for partimus GmbH
import frrtest


class TestBgpEvpnNexthop(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_nexthop"


TestBgpEvpnNexthop.okfail("EVPN next hop keeps the family of the route's next hop:")
