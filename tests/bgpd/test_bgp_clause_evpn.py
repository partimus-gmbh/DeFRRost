# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseEvpn(frrtest.TestMultiOut):
    program = "./test_bgp_clause_evpn"


TestBgpClauseEvpn.okfail("ip-family for each kind of route")
TestBgpClauseEvpn.okfail("each overlay index against an address, a list and none")
TestBgpClauseEvpn.okfail("gateway-ip and router-mac in one entry and in two")
TestBgpClauseEvpn.okfail("router-mac over several")
TestBgpClauseEvpn.okfail("gateway-ip at the export of a tenant")
