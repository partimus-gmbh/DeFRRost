# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseFields(frrtest.TestMultiOut):
    program = "./test_bgp_clause_fields"


TestBgpClauseFields.okfail("the numbers of a route")
TestBgpClauseFields.okfail("the VRF and the interface that a route is from")
TestBgpClauseFields.okfail("lists and aliases")
TestBgpClauseFields.okfail("the labels of an EVPN route")
TestBgpClauseFields.okfail("the type and the route distinguisher of an EVPN route")
TestBgpClauseFields.okfail("the dataplane of a VPN route")
TestBgpClauseFields.okfail("the origin validation")
